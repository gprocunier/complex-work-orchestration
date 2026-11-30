"""Finite read-only arguments and output for registered findings callbacks."""

from __future__ import annotations

from base64 import b64encode
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
from shlex import join as shell_display
from collections.abc import Callable
from time import monotonic
from subprocess import TimeoutExpired
from typing import TYPE_CHECKING

from cwo_core.outbound_screen import require_clean
from cwo_core.worker_findings import MAX_COMMAND_BYTES, MAX_EVIDENCE_EXCERPT_BYTES, MAX_OUTPUT_BYTES as MAX_OUTPUT_BYTES

if TYPE_CHECKING:
    from .transport.protocol_pipes import ProtocolPipeChild

EXEC_COMMAND = 'exec_command'
WRITE_STDIN = 'write_stdin'
TOOLS = (EXEC_COMMAND, WRITE_STDIN)
MAX_TOOL_BYTES = 8192
COMMAND_SECONDS = 5
_MAX_ARGUMENTS = 32
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}')
_CONTROL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]')
_READERS = frozenset({'cat', 'head', 'tail', 'wc', 'sha256sum'})
_GIT_READERS = frozenset({'status', 'log', 'show', 'diff', 'ls-files', 'blame', 'rev-parse'})
_GIT_FLAGS = frozenset({
    '--short', '--oneline', '--name-only', '--name-status', '--stat', '--summary',
    '--no-merges', '--follow', '--cached', '--staged', '--show-toplevel', '--abbrev-ref',
    '--show-current', '--porcelain', '-s', '-p', '-U0',
})
_RG_FLAGS = frozenset({'-n', '-F', '-i', '-l', '-w', '-S', '--line-number', '--fixed-strings',
                         '--ignore-case', '--files-with-matches', '--word-regexp', '--smart-case'})
_BOOTSTRAP = """import os, resource, select, sys
os.write(1, b'cwo-boundary-ready\\n')
if not select.select([0], [], [], 10)[0] or os.read(0, 1) != b'1':
    sys.exit(73)
# Keep stdin valid at EOF without exposing the input gate or /dev/null.
read_end, write_end = os.pipe()
os.close(write_end)
os.dup2(read_end, 0)
os.close(read_end)
if sys.argv.pop(1) == 'merge':
    os.dup2(1, 2)
_, maximum = resource.getrlimit(resource.RLIMIT_NOFILE)
os.closerange(3, maximum if maximum > 0 else 2147483647)
os.execv(sys.argv[1], sys.argv[1:])
"""
_TOOL = """import base64, sys
source = base64.b64decode(sys.argv.pop(1), validate=True)
sys.argv.pop(0)
path = sys.argv[0]
exec(compile(source, path, 'exec'), {'__name__': '__main__', '__file__': path})
"""


class FindingsCommandRefused(ValueError):
    """The host refused a bounded read-only tool request or its output."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise FindingsCommandRefused(reason)


@dataclass(frozen=True)
class FindingsCommand:
    argv: tuple[str, ...]
    display: str
    scripted: bool = False


@dataclass(frozen=True)
class FindingsCommandResult:
    call_id: str
    command: str
    exit_code: int
    output: str
    output_sha256: str

    def transcript_row(self) -> dict[str, str | int]:
        excerpt = self.output.encode('utf-8')[:MAX_EVIDENCE_EXCERPT_BYTES].decode('utf-8', 'ignore')
        return {'call_id': self.call_id, 'command': self.command, 'exit_code': self.exit_code,
                'output_sha256': self.output_sha256, 'excerpt': excerpt}

    def reply(self) -> bytes:
        return json.dumps(self.observation(), ensure_ascii=False, separators=(',', ':')).encode('utf-8')

    def observation(self) -> dict[str, str | int]:
        return {**self.transcript_row(), 'output': self.output}


class PinnedTool:
    """One accepted byte snapshot and at most one successful check and run."""

    def __init__(self, scope: dict, source: bytes, *, release: Callable[[Callable[[], None]], None] | None = None):
        _require(type(source) is bytes and 0 < len(source) <= MAX_TOOL_BYTES,
                 'The accepted tool exceeds its script byte bound.')
        self._digest = sha256(source).hexdigest()
        _require(self._digest == scope['script_sha256'], 'The accepted tool digest changed.')
        self._path, self.result = scope['path'], scope['result']
        self._argv = (tuple(scope['self_check']['argv']), tuple(scope['argv']))
        self._stdout = scope['self_check']['stdout']
        self._release = release
        self._source = b64encode(source).decode('ascii')
        self._observations: list[FindingsCommandResult] = []
        self._refused = False

    def arguments(self, phase: str) -> dict[str, list[str]]:
        return _tool_arguments(self._path, phase)

    def release(self, gate: Callable[[], None]) -> None:
        if self._release is None:
            raise FindingsCommandRefused('The original scripted callback approval is missing.')
        try:
            self._release(gate)
        except (OSError, ValueError) as refusal:
            raise FindingsCommandRefused('The approved tool gate was refused.') from refusal

    def command(self, arguments: object, interpreter: str) -> FindingsCommand:
        step = len(self._observations)
        approved = self.arguments('check' if step == 0 else 'run')
        _require(not self._refused and step < 2 and arguments == approved,
                 'Use the approved tool self-check and run in order.')
        argv = (interpreter, '-I', '-S', '-B', '-c', _TOOL, self._source, self._path, *self._argv[step])
        return FindingsCommand(argv, shell_display(approved['argv']), scripted=True)

    def observe(self, observation: FindingsCommandResult) -> None:
        check = not self._observations
        self._refused = observation.exit_code != 0 or (check and observation.output != self._stdout)
        _require(not self._refused, 'The tool self-check failed.' if check else 'The accepted tool run failed.')
        self._observations.append(observation)

    def receipt(self) -> dict:
        _require(len(self._observations) == 2 and not self._refused, 'The accepted tool did not complete.')
        return {'script_sha256': self._digest, 'observations': [row.observation() for row in self._observations]}


def _tool_arguments(path: str, phase: str) -> dict[str, list[str]]:
    return {'argv': [path, '--self-check'] if phase == 'check' else [path]}


def verify_tool_receipt(evidence: object, scope: dict, report: dict) -> None:
    _require(type(evidence) is dict and evidence.keys() == {'script_sha256', 'observations'}
             and evidence['script_sha256'] == scope['script_sha256'], 'The approved tool receipt changed.')
    rows, transcript = evidence['observations'], report['transcript']
    _require(type(rows) is list and len(rows) == len(transcript) == 2, 'The approved tool must complete both phases.')
    cited = {citation['call_id'] for finding in report['report']['findings'] for citation in finding['evidence']}
    for phase, row, observed in zip(('check', 'run'), rows, transcript, strict=True):
        display = shell_display(_tool_arguments(scope['path'], phase)['argv'])
        _require(type(row) is dict and type(row.get('output')) is str, 'The raw tool output is missing.')
        result = screened_result(observed['call_id'], FindingsCommand((), display), 0, row['output'].encode('utf-8'))
        _require(row == result.observation() and result.transcript_row() == observed and result.call_id in cited,
                 'The report must cite the original self-check and tool output.')
    _require(rows[0]['output'] == scope['self_check']['stdout'], 'The tool self-check did not match its approved output.')


def registrations() -> list[dict[str, object]]:
    argv = {'type': 'array', 'minItems': 1, 'maxItems': _MAX_ARGUMENTS,
            'items': {'type': 'string', 'maxLength': MAX_COMMAND_BYTES}}
    command = _registration(EXEC_COMMAND, {'argv': argv},
                            'Run one bounded read-only repository command with literal argv. Wait for its reply before another tool call.')
    poll = _registration(WRITE_STDIN,
                         {'call_id': {'type': 'string', 'maxLength': 128}, 'chars': {'type': 'string', 'const': ''}},
                         'Read back one completed exec_command by call_id with empty chars. Wait for this reply before another tool call.')
    return [command, poll]


def _registration(name: str, properties: dict[str, object], description: str) -> dict[str, object]:
    return {'type': 'function', 'name': name, 'description': description,
            'inputSchema': {'type': 'object', 'properties': properties, 'required': list(properties),
                            'additionalProperties': False}}


def _inside_checkout(worktree: Path, raw: str) -> bool:
    path = PurePosixPath(raw)
    return (bool(raw) and not path.is_absolute() and '..' not in path.parts
            and (worktree / path).resolve().is_relative_to(worktree))


def _reader_argv(name: str, args: list[str], worktree: Path) -> list[str]:
    options: list[str] = []
    if name in {'head', 'tail'} and len(args) >= 2 and args[0] == '-n':
        _require(re.fullmatch(r'[0-9]{1,5}', args[1]) is not None, 'Invalid read-only line count.')
        options, args = args[:2], args[2:]
    _require(bool(args) and all(_inside_checkout(worktree, arg) for arg in args),
             'A checkout-relative file is required.')
    return [*options, '--', *args]


def _search_argv(args: list[str], worktree: Path) -> list[str]:
    if args == ['--files']:
        return ['--no-config', '--files']
    flags = []
    while args and args[0] in _RG_FLAGS:
        flags.append(args[0])
        args = args[1:]
    if args and args[0] == '--':
        args = args[1:]
    _require(bool(args) and all(_inside_checkout(worktree, arg) for arg in args[1:]),
             'A text pattern and checkout-relative search paths are required.')
    return ['--no-config', '--color', 'never', *flags, '--', *args]


def _git_argv(args: list[str], worktree: Path) -> list[str]:
    _require(bool(args) and args[0] in _GIT_READERS, 'Unapproved read-only Git subcommand.')
    for arg in args[1:]:
        if arg.startswith('-'):
            _require(arg in _GIT_FLAGS or arg == '--' or re.fullmatch(r'(?:-n|--max-count=)[1-9][0-9]{0,3}', arg)
                     is not None, 'Unapproved read-only Git option.')
        else:
            _require(_inside_checkout(worktree, arg), 'Git operands must stay within the assigned checkout.')
    subcommand = args[0]
    no_helpers = ['--no-ext-diff', '--no-textconv'] if subcommand in {'log', 'show', 'diff'} else []
    return ['--no-pager', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/nonexistent',
            subcommand, *no_helpers, *args[1:]]


def command_arguments(arguments: object, worktree: Path) -> FindingsCommand:
    _require(type(arguments) is dict and arguments.keys() == {'argv'}, 'Literal argv is required.')
    argv = arguments['argv']
    _require(type(argv) is list and 1 <= len(argv) <= _MAX_ARGUMENTS
             and all(type(arg) is str and len(arg) <= MAX_COMMAND_BYTES and not _CONTROL.search(arg)
                     and '\n' not in arg and '\t' not in arg for arg in argv), 'Invalid read-only command arguments.')
    display = shell_display(argv)
    _require(len(display.encode('utf-8')) <= MAX_COMMAND_BYTES, 'Read-only command exceeds its byte limit.')
    name, *args = argv
    if name in _READERS:
        selected = _reader_argv(name, args, worktree)
    elif name == 'rg':
        selected = _search_argv(args, worktree)
    elif name == 'git':
        selected = _git_argv(args, worktree)
    else:
        raise FindingsCommandRefused('Unapproved read-only executable.')
    return FindingsCommand((f'/usr/bin/{name}', *selected), display)


def poll_call_id(arguments: object) -> str:
    _require(type(arguments) is dict and arguments.keys() == {'call_id', 'chars'} and arguments['chars'] == '',
             'Only an empty findings poll is allowed.')
    return checked_call_id(arguments['call_id'])


def checked_call_id(call_id: object) -> str:
    _require(type(call_id) is str and _ID.fullmatch(call_id) is not None, 'Invalid findings call identity.')
    return call_id


def canonical_call_id(raw: str) -> str:
    if _ID.fullmatch(raw) is not None:
        return raw
    return 'cwo-' + sha256(raw.encode('utf-8')).hexdigest()


def bootstrap_command(validator: str, argv: list[str], *, scripted: bool = False) -> list[str]:
    return [validator, '-I', '-S', '-c', _BOOTSTRAP, 'separate' if scripted else 'merge', *argv]


def readonly_launch_args(launcher: str, validator: str, worker: str, runtime: tuple[str, ...],
                         block: int, info: int) -> list[str]:
    from .registered_containment_observations import namespace_options

    argv = namespace_options(launcher, (*runtime, validator, worker, worker + '/.git'), block, info)
    return [*argv, '--symlink', 'usr/bin', '/bin', '--chdir', worker,
            '--setenv', 'HOME', '/nonexistent', '--setenv', 'LC_ALL', 'C.UTF-8',
            '--setenv', 'PATH', '/usr/bin:/bin', '--setenv', 'GIT_CONFIG_NOSYSTEM', '1',
            '--setenv', 'GIT_CONFIG_GLOBAL', '/nonexistent', '--setenv', 'GIT_OPTIONAL_LOCKS', '0',
            '--setenv', 'GIT_TERMINAL_PROMPT', '0', '--remount-ro', '/']


def read_command_output(process: ProtocolPipeChild, deadline: float,
                        require_current: Callable[[], None]) -> tuple[int, bytes]:
    """Read approved output and require an exit before exposing any bytes."""
    output, stderr_bytes = bytearray(), 0
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout.fileno(), selectors.EVENT_READ, output)
        selector.register(process.stderr.fileno(), selectors.EVENT_READ, None)
        while selector.get_map():
            require_current()
            remaining = deadline - monotonic()
            _require(remaining > 0, 'Read-only command deadline exceeded.')
            for key, _ in selector.select(min(remaining, .05)):
                chunk = os.read(key.fd, MAX_OUTPUT_BYTES - len(output) - stderr_bytes + 1)
                if not chunk:
                    selector.unregister(key.fd)
                elif key.data is output:
                    output.extend(chunk)
                else:
                    stderr_bytes += len(chunk)
                _require(len(output) + stderr_bytes <= MAX_OUTPUT_BYTES, 'Read-only command output exceeds its byte limit.')
    require_current()
    remaining = deadline - monotonic()
    _require(remaining > 0, 'Read-only command deadline exceeded.')
    try:
        code = process.wait(timeout=remaining)
    except TimeoutExpired:
        raise FindingsCommandRefused('Read-only command deadline exceeded.') from None
    _require(type(code) is int, 'Read-only command exit is unresolved.')
    _require(not stderr_bytes, 'Read-only command emitted a diagnostic on stderr.')
    return code, bytes(output)


def screened_result(call_id: str, command: FindingsCommand, code: int, data: bytes) -> FindingsCommandResult:
    _require(len(data) <= MAX_OUTPUT_BYTES, 'Read-only command output exceeds its byte limit.')
    output = data.decode('utf-8')
    _require(_CONTROL.search(output) is None, 'Read-only command output contains unsupported control characters.')
    require_clean(data, surface='registered-findings-command-output')
    return FindingsCommandResult(checked_call_id(call_id), command.display, code, output, sha256(data).hexdigest())

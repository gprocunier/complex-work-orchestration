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
from shlex import join as shell_display, split as shell_split
from collections.abc import Callable, Iterator
from time import monotonic
from subprocess import TimeoutExpired
from typing import TYPE_CHECKING

from cwo_core.outbound_screen import require_clean
from cwo_core.ownership_producer import MAX_TEXT_BYTES
from cwo_core.worker_findings import MAX_COMMAND_BYTES, MAX_EVIDENCE_EXCERPT_BYTES, MAX_OUTPUT_BYTES as MAX_OUTPUT_BYTES

if TYPE_CHECKING:
    from .transport.protocol_pipes import ProtocolPipeChild

EXEC_COMMAND = 'exec_command'
WRITE_STDIN = 'write_stdin'
TOOLS = (EXEC_COMMAND, WRITE_STDIN)
MAX_TOOL_BYTES = 8192
COMMAND_SECONDS = 5
_MAX_ARGUMENTS = 32
_MAX_SHELL_COMMANDS = 4
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}')
_CONTROL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]')
_READERS = frozenset({'cat', 'head', 'tail', 'wc', 'sha256sum'})
_LS_OPTIONS = frozenset({'--all', '--almost-all', '--directory', '--human-readable', '--reverse'})
_WC_OPTIONS = frozenset({'--bytes', '--chars', '--lines', '--words', '--max-line-length'})
_GIT_READERS = frozenset({'status', 'log', 'show', 'diff', 'ls-files', 'blame', 'rev-parse'})
_GIT_FLAGS = frozenset({
    '--short', '--oneline', '--name-only', '--name-status', '--stat', '--summary',
    '--no-merges', '--follow', '--cached', '--staged', '--show-toplevel', '--abbrev-ref',
    '--show-current', '--porcelain', '--porcelain=v1', '--porcelain=v2', '--branch', '--no-patch', '-s', '-p', '-sb', '-U0',
})
_SEARCH_FLAGS = frozenset({'--line-number', '--fixed-strings', '--ignore-case', '--files-with-matches',
                           '--word-regexp', '--count', '--invert-match', '--no-filename', '--with-filename'})
_RG_OPTIONS = _SEARCH_FLAGS | {'--smart-case', '--hidden'}
_GREP_OPTIONS = _SEARCH_FLAGS | {'--recursive', '--extended-regexp', '--only-matching'}
_JQ_OPTIONS = frozenset({'--compact-output', '--sort-keys', '--raw-output', '--null-input', '--slurp',
                         '--raw-input', '--exit-status', '--monochrome-output'})
_FIND_VALUES = dict.fromkeys(('-name', '-iname', '-path', '-ipath'), r'.+') | {
    '-type': '[fdlbcps]', '-maxdepth': '[0-9]{1,5}', '-mindepth': '[0-9]{1,5}',
}
_FIND_FLAGS = frozenset({'-print', '-empty', '-not', '!', '-and', '-a', '-or', '-o', '(', ')'})
_SHELL_NAMES = frozenset({name for shell in ('sh', 'bash') for name in (shell, f'/bin/{shell}', f'/usr/bin/{shell}')})
_SHELL_TOKEN = re.compile(
    r''' *(?:(?P<operator>&&|[;|])|(?P<word>(?:'[^']*'|"(?:[^"\\$`]|\\["\\])*"|[^\s'";&|<>()$`\\*?\[\]~{}!#])+))'''
)
_JQ_ADDRESS_KIB = 256 * 1024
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
source_end = 2 + int(sys.argv[1])
source = base64.b64decode(''.join(sys.argv[2:source_end]), validate=True)
del sys.argv[:source_end]
path = sys.argv[0]
exec(compile(source, path, 'exec'), {'__name__': '__main__', '__file__': path})
"""


class FindingsCommandRefused(ValueError):
    """The host refused a bounded read-only tool request or its output."""


class FindingsCommandBudgetRefused(FindingsCommandRefused):
    """An otherwise authorized command exceeded the original command budget."""


class FindingsOutputLimitRefused(FindingsCommandRefused):
    """The command exceeded the host's fixed output capture limit."""

    def __init__(self) -> None:
        super().__init__('Read-only command output exceeds its byte limit.')


class FindingsSettledOutputLimitRefused(FindingsOutputLimitRefused):
    """A literal read-only command exceeded its capture limit and was cleaned up."""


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
        encoded = b64encode(source).decode('ascii')
        # The ownership producer bounds each launcher argument independently.
        self._source_parts = tuple(encoded[start:start + MAX_TEXT_BYTES]
                                   for start in range(0, len(encoded), MAX_TEXT_BYTES))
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
        argv = (interpreter, '-I', '-S', '-B', '-c', _TOOL, str(len(self._source_parts)), *self._source_parts,
                self._path, *self._argv[step])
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
        expected = result.observation() if report['version'] == 2 else result.transcript_row()
        _require(row == result.observation() and expected == observed and result.call_id in cited,
                 'The report must cite the original self-check and tool output.')
    _require(rows[0]['output'] == scope['self_check']['stdout'], 'The tool self-check did not match its approved output.')


def registrations() -> list[dict[str, object]]:
    argv = {'type': 'array', 'minItems': 1, 'maxItems': _MAX_ARGUMENTS,
            'items': {'type': 'string', 'maxLength': MAX_COMMAND_BYTES}}
    command = _registration(
        EXEC_COMMAND, {'argv': argv},
        'Inspect the checkout with literal argv and relative paths using pwd, ls, cat, head, tail, wc, sha256sum, grep, rg, find, '
        f'git log/show/diff/status/ls-files/blame/rev-parse, jq, or printf. Keep output within {MAX_OUTPUT_BYTES:,} bytes. '
        "rg honors ignore files. List with `rg --files --hidden DIR` or search with one pattern using `rg -n --hidden 'foo|bar' DIR`. "
        'Use sh or bash -c/-lc to combine up to four commands with ;, && or |. Wait for the reply before another tool call.',
    )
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


def _paths(args: list[str], worktree: Path, *, reject_options: bool = False) -> list[str]:
    if args[:1] == ['--']:
        args = args[1:]
    elif reject_options and args and args[0] != '-':
        _require(not args[0].startswith('-'), 'Unapproved read-only command option.')
    _require(all(_inside_checkout(worktree, path) for path in args), 'Paths must be relative to the assigned checkout.')
    return args


def _split_flags(args: list[str], allowed: frozenset[str], short: str) -> tuple[list[str], list[str]]:
    end = next((index for index, arg in enumerate(args) if arg not in allowed and not re.fullmatch(short, arg)), len(args))
    return args[:end], args[end:]


def _ls_argv(args: list[str], worktree: Path) -> list[str]:
    flags, paths = _split_flags(args, _LS_OPTIONS, r'-[aAdFhlpSrt1]+')
    return ['--color=never', *flags, '--', *_paths(paths, worktree, reject_options=True)]


def _reader_argv(name: str, args: list[str], worktree: Path, *, piped: bool) -> list[str]:
    options: list[str] = []
    if name == 'wc':
        options, args = _split_flags(args, _WC_OPTIONS, r'-[cmlwL]+')
    elif name in {'head', 'tail'} and args:
        options, args = _count_flags(args)
    paths = _paths(args, worktree, reject_options=True)
    _require(bool(paths) or piped, 'A checkout-relative file is required.')
    return [*options, '--', *paths]


def _count_flags(args: list[str]) -> tuple[list[str], list[str]]:
    if args[0] in {'-n', '-c'}:
        _require(len(args) >= 2 and re.fullmatch(r'[0-9]{1,5}', args[1]) is not None,
                 'Invalid read-only line or byte count.')
        return args[:2], args[2:]
    if re.fullmatch(r'-[nc]?[0-9]{1,5}', args[0]):
        option = args[0] if args[0][1] in 'nc' else '-n' + args[0][1:]
        return [option], args[1:]
    return [], args


def _search_flags(name: str, args: list[str]) -> tuple[list[str], list[str]]:
    allowed, short = (_RG_OPTIONS, r'-[nFilwScvHNo]+') if name == 'rg' else (_GREP_OPTIONS, r'-[nFilwcEroHv]+')
    flags, rest = [], args
    while rest:
        prefix, rest = _split_flags(rest, allowed, short)
        flags.extend(prefix)
        option = rest[0] if rest else None
        if option not in {'-m', '--max-count'} and not (name == 'rg' and option in {'-g', '--glob'}):
            break
        _require(len(rest) >= 2, 'A read-only search option is missing its value.')
        if option in {'-m', '--max-count'}:
            _require(re.fullmatch(r'[1-9][0-9]{0,4}', rest[1]) is not None, 'Invalid read-only match count.')
            flags.append('--max-count=' + rest[1])
        else:
            flags.append('--glob=' + rest[1])
        rest = rest[2:]
    return flags, rest


def _search_argv(name: str, args: list[str], worktree: Path, *, piped: bool) -> list[str]:
    if name == 'rg' and args[:1] == ['--files']:
        flags, paths = _search_flags(name, args[1:])
        return ['--no-config', '--files', *flags, '--', *_paths(paths, worktree, reject_options=True)]
    flags, rest = _search_flags(name, args)
    if rest and rest[0] in {'--', '-e', '--regexp'}:
        rest = rest[1:]
    else:
        _require(bool(rest) and not rest[0].startswith('-'), 'Unapproved read-only search option or missing pattern.')
    _require(bool(rest), 'A read-only text search pattern is required.')
    fixed = ['--no-config', '--color', 'never'] if name == 'rg' else ['--color=never', '--binary-files=without-match']
    paths = _paths(rest[1:], worktree)
    if name == 'rg' and not piped and not paths:
        paths = ['.']
    return [*fixed, *flags, '--', rest[0], *paths]


def _find_argv(args: list[str], worktree: Path) -> list[str]:
    end = next((index for index, arg in enumerate(args)
                if arg.startswith('-') or arg in _FIND_FLAGS or arg == ','), len(args))
    expression = iter(args[end:])
    for option in expression:
        value_format = _FIND_VALUES.get(option)
        if value_format is None:
            _require(option in _FIND_FLAGS, 'Unapproved read-only find expression.')
        else:
            _require(re.fullmatch(value_format, next(expression, '')) is not None, 'Invalid read-only find option value.')
    return ['-P', *(_paths(args[:end], worktree) or ['.']), *args[end:]]


def _jq_argv(args: list[str], worktree: Path) -> list[str]:
    flags, rest = _split_flags(args, _JQ_OPTIONS, r'-[cSrnseRM]+')
    if rest[:1] == ['--']:
        rest = rest[1:]
    _require(bool(rest) and bool(rest[0]) and not rest[0].startswith('-'), 'A literal jq filter is required.')
    program, *files = rest
    _require(re.match(r'\s*(?:module|import|include)\b', program.lstrip('\ufeff')) is None,
             'jq filter module loading is unavailable.')
    return ['-M', '-L', '/nonexistent', *flags, '--', program, *_paths(files, worktree)]


def _git_argv(args: list[str], worktree: Path) -> list[str]:
    _require(bool(args) and args[0] in _GIT_READERS, 'Unapproved read-only Git subcommand.')
    operands = iter(args[1:])
    for arg in operands:
        if arg in {'-n', '--max-count'}:
            _require(re.fullmatch(r'[1-9][0-9]{0,3}', next(operands, '')) is not None, 'Invalid read-only Git count.')
            continue
        if arg.startswith('-'):
            _require(arg in _GIT_FLAGS or arg == '--' or re.fullmatch(r'(?:-|-n|--max-count=)[1-9][0-9]{0,3}', arg)
                     is not None, 'Unapproved read-only Git option.')
        else:
            _require(_inside_checkout(worktree, arg), 'Git operands must stay within the assigned checkout.')
    subcommand = args[0]
    no_helpers = ['--no-ext-diff', '--no-textconv'] if subcommand in {'log', 'show', 'diff'} else []
    return ['--no-pager', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/nonexistent', '-c', 'log.showSignature=false',
            subcommand, *no_helpers, *args[1:]]


_COMMAND_RESOLVERS = {'git': _git_argv, 'ls': _ls_argv, 'find': _find_argv, 'jq': _jq_argv}


def _resolve_argv(argv: list[str], worktree: Path, *, piped: bool = False) -> tuple[str, ...]:
    name, *args = argv
    if name in _COMMAND_RESOLVERS:
        selected = _COMMAND_RESOLVERS[name](args, worktree)
    elif name in _READERS:
        selected = _reader_argv(name, args, worktree, piped=piped)
    elif name in {'grep', 'rg'}:
        selected = _search_argv(name, args, worktree, piped=piped)
    elif name == 'pwd':
        _require(args in ([], ['-P'], ['-L']), 'Unapproved read-only pwd option.')
        selected = args
    elif name == 'printf':
        _require(len(args) == 1 and len(args[0].encode('utf-8')) <= 128 and re.fullmatch(r'(?:[^%\\]|\\n)+', args[0]),
                 'printf requires one short literal delimiter and allows only newline escapes.')
        selected = ['%b', *args]
    else:
        raise FindingsCommandRefused('Unapproved read-only executable.')
    return (f'/usr/bin/{name}', *selected)


def _shell_commands(source: str) -> Iterator[tuple[list[str], str | None]]:
    words: list[str] = []
    end = 0
    source = source.strip(' ')
    while end < len(source):
        token = _SHELL_TOKEN.match(source, end)
        _require(token is not None, 'Unapproved shell wrapper syntax.')
        end = token.end()
        operator = token.group('operator')
        if operator is None:
            words.extend(shell_split(token.group('word')))
        else:
            _require(bool(words), 'The shell wrapper requires nonempty commands.')
            yield words, operator
            words = []
    _require(bool(words), 'The shell wrapper requires nonempty commands.')
    yield words, None


def _render_shell_stage(argv: tuple[str, ...]) -> str:
    literal = shell_display(argv)
    return f'(ulimit -v {_JQ_ADDRESS_KIB} && exec {literal})' if argv[0] == '/usr/bin/jq' else literal


def _shell_argv(args: list[str], worktree: Path) -> tuple[str, ...]:
    _require(len(args) == 2 and args[0] in {'-c', '-lc'}, 'Use one literal shell wrapper after -c or -lc.')
    commands = list(_shell_commands(args[1]))
    _require(len(commands) <= _MAX_SHELL_COMMANDS and sum(len(words) for words, _ in commands) <= _MAX_ARGUMENTS,
             'The shell wrapper exceeds its command or argument limit.')
    parts, piped = [], False
    # The shell receives only individually quoted resolved argv and fixed operators from the lexer.
    for words, operator in commands:
        parts.append(_render_shell_stage(_resolve_argv(words, worktree, piped=piped)))
        if operator is not None:
            parts.append(operator)
        piped = operator == '|'
    return '/usr/bin/sh', '-c', ' '.join(parts)


def command_arguments(arguments: object, worktree: Path) -> FindingsCommand:
    _require(type(arguments) is dict and arguments.keys() == {'argv'}, 'Literal argv is required.')
    argv = arguments['argv']
    _require(type(argv) is list and 1 <= len(argv) <= _MAX_ARGUMENTS
             and all(type(arg) is str and len(arg) <= MAX_COMMAND_BYTES and not _CONTROL.search(arg)
                     and '\n' not in arg and '\t' not in arg for arg in argv), 'Invalid read-only command arguments.')
    display = shell_display(argv)
    try:
        _require(len(display.encode('utf-8')) <= MAX_COMMAND_BYTES, 'Read-only command exceeds its byte limit.')
    except UnicodeError:
        raise FindingsCommandRefused('Read-only command arguments must be UTF-8.') from None
    name, *args = argv
    if name in _SHELL_NAMES:
        return FindingsCommand(_shell_argv(args, worktree), display)
    selected = _resolve_argv(argv, worktree)
    if name == 'jq':
        selected = ('/usr/bin/sh', '-c', _render_shell_stage(selected))
    return FindingsCommand(selected, display)


def poll_call_id(arguments: object) -> str:
    _require(type(arguments) is dict and arguments.keys() == {'call_id', 'chars'} and arguments['chars'] == '',
             'Only an empty findings poll is allowed.')
    return checked_call_id(arguments['call_id'])


def checked_call_id(call_id: object) -> str:
    _require(type(call_id) is str and _ID.fullmatch(call_id) is not None, 'Invalid findings call identity.')
    return call_id


def canonical_call_id(raw: str) -> str:
    return raw if _ID.fullmatch(raw) is not None else 'cwo-' + sha256(raw.encode('utf-8')).hexdigest()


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
            '--setenv', 'GIT_ALLOW_PROTOCOL', '', '--setenv', 'GIT_NO_LAZY_FETCH', '1',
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
                if len(output) + stderr_bytes > MAX_OUTPUT_BYTES:
                    require_current()
                    _require(monotonic() < deadline, 'Read-only command deadline exceeded.')
                    raise FindingsOutputLimitRefused()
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

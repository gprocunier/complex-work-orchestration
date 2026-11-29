"""Offline schema launcher and exact executable observations."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat

RUNTIME_DIRECTORIES = ('/usr', '/lib', '/lib64')

_FILE_IDENTITY_FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size',
                         'st_mtime_ns', 'st_ctime_ns')

_SCHEMA_EXEC = r'''
import hashlib, json, os, stat, sys
fields, expected = json.loads(sys.argv[1])
command = sys.argv[2:]
descriptor = os.open(command[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
with os.fdopen(descriptor, 'rb') as stream:
    before = os.fstat(descriptor)
    observed = [getattr(before, name) for name in fields]
    if stat.S_ISREG(before.st_mode) and observed == expected[1]:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = os.fstat(descriptor)
        if digest == expected[0] and [getattr(after, name) for name in fields] == observed:
            os.execv(command[0], command)
sys.exit('The mounted executable changed before schema generation.')
'''


class SelectedProbeError(ValueError):
    """A fixed diagnostic refused or could not establish its physical boundary."""


def _need(condition, message):
    if not condition:
        raise SelectedProbeError(message)


def file_identity(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(descriptor)
        _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
              f'A distinct regular file is required for {path.name!r} (hard-link count {before.st_nlink}).')
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = path.stat(follow_symlinks=False)
    identity = [getattr(before, name) for name in _FILE_IDENTITY_FIELDS]
    _need(identity == [getattr(after, name) for name in _FILE_IDENTITY_FIELDS],
          'The selected file changed during identity observation.')
    return [digest, identity]


def regular_file_sha256(path):
    _need(path.is_absolute() and path.resolve() == path, 'A direct absolute regular file is required.')
    return file_identity(path)[0]


def observe_binary(binary):
    try:
        _need(binary.resolve() == binary and os.access(binary, os.X_OK),
              'A direct, executable Codex regular file is required.')
        return file_identity(binary)
    except OSError as exc:
        raise SelectedProbeError('The selected Codex executable is unavailable.') from exc


def fixed_launcher():
    launcher = Path('/usr/bin/bwrap').resolve()
    try:
        regular_file_sha256(launcher)
    except OSError as exc:
        raise SelectedProbeError('The fixed namespace launcher is unavailable.') from exc
    return launcher


def schema_launcher(workspace, binary, identity):
    argv = [str(fixed_launcher()), '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL']
    for directory in RUNTIME_DIRECTORIES:
        argv += ['--ro-bind', directory, directory]
    return [*argv, '--symlink', 'usr/bin', '/bin', '--proc', '/proc', '--dev', '/dev',
            '--ro-bind', str(binary), str(binary), '--bind', str(workspace), str(workspace),
            '--chdir', str(workspace), '--remount-ro', '/', '--', '/usr/bin/python3', '-I', '-S',
            '-c', _SCHEMA_EXEC, json.dumps([_FILE_IDENTITY_FIELDS, identity])]

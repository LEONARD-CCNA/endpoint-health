"""A fake machine for the Linux collector tests."""

from __future__ import annotations

import fnmatch
import posixpath
from types import SimpleNamespace

import pytest

from endpointhealth.system import CommandResult


class FakeSystem:
    def __init__(self, files=None, commands=None, statvfs=None, admin=False, load=(0.2, 0.3, 0.4), cpus=4):
        self.files = dict(files or {})
        self.commands = dict(commands or {})   # " ".join(args) -> CommandResult | (rc, stdout)
        self.statvfs_map = dict(statvfs or {})
        self.admin = admin
        self.load = load
        self.cpus = cpus
        self.mtimes = {}
        self.ran = []

    def read_text(self, path):
        value = self.files.get(path)
        if isinstance(value, Exception):
            raise value
        return value

    def exists(self, path):
        return path in self.files or any(f.startswith(path.rstrip("/") + "/") for f in self.files)

    def glob(self, directory, pattern):
        directory = directory.rstrip("/")
        return sorted(
            p for p in self.files
            if posixpath.dirname(p) == directory and fnmatch.fnmatch(posixpath.basename(p), pattern)
        )

    def mtime(self, path):
        return self.mtimes.get(path)

    def which(self, name):
        return name if any(k.split()[0] == name for k in self.commands) else None

    def run(self, args, timeout=None):
        self.ran.append(" ".join(args))
        value = self.commands.get(" ".join(args))
        if value is None:
            return None if self.which(args[0]) is None else CommandResult(1, "", "not recorded")
        if isinstance(value, tuple):
            return CommandResult(value[0], value[1])
        return value

    def statvfs(self, path):
        if path not in self.statvfs_map:
            raise OSError("no such mount")
        total_gb, free_gb, inodes, ifree = self.statvfs_map[path]
        block = 4096
        return SimpleNamespace(
            f_frsize=block, f_blocks=int(total_gb * 1024**3 / block), f_bavail=int(free_gb * 1024**3 / block),
            f_files=inodes, f_favail=ifree,
        )

    def getloadavg(self):
        return self.load

    def cpu_count(self):
        return self.cpus

    def hostname(self):
        return "testhost"

    def kernel(self):
        return "6.8.0-test"

    def is_admin(self):
        return self.admin


@pytest.fixture
def fake():
    return FakeSystem

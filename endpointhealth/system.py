"""Access to the machine being checked.

Collectors never touch the operating system directly. They go through a
System object, so tests can hand them a fake one with recorded files and
command output.
"""

from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str = ""


class System:
    """The real machine."""

    def __init__(self, root: str = "/", timeout: int = 60):
        self.root = Path(root)
        self.timeout = timeout

    # files -------------------------------------------------------------
    def path(self, path: str) -> Path:
        return self.root / path.lstrip("/")

    def read_text(self, path: str) -> str | None:
        try:
            return self.path(path).read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, NotADirectoryError):
            return None
        except PermissionError:
            raise

    def exists(self, path: str) -> bool:
        return self.path(path).exists()

    def glob(self, directory: str, pattern: str) -> list[str]:
        base = self.path(directory)
        if not base.is_dir():
            return []
        return sorted("/" + str(p.relative_to(self.root)) for p in base.glob(pattern) if p.is_file())

    def mtime(self, path: str) -> float | None:
        try:
            return self.path(path).stat().st_mtime
        except OSError:
            return None

    # commands ----------------------------------------------------------
    def which(self, name: str) -> str | None:
        return shutil.which(name)

    def run(self, args: list[str], timeout: int | None = None) -> CommandResult | None:
        """Run a command. Returns None if the program isn't installed."""
        if self.which(args[0]) is None:
            return None
        env = dict(os.environ, LC_ALL="C", LANG="C")
        try:
            done = subprocess.run(
                args,
                capture_output=True,
                timeout=timeout or self.timeout,
                env=env,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return CommandResult(124, "", f"timed out after {timeout or self.timeout}s")
        except OSError as exc:
            return CommandResult(126, "", str(exc))
        return CommandResult(
            done.returncode,
            done.stdout.decode("utf-8", "replace"),
            done.stderr.decode("utf-8", "replace"),
        )

    # system calls ------------------------------------------------------
    def statvfs(self, path: str):
        return os.statvfs(path)

    def getloadavg(self) -> tuple[float, float, float] | None:
        try:
            return os.getloadavg()
        except (OSError, AttributeError):
            return None

    def cpu_count(self) -> int | None:
        return os.cpu_count()

    def hostname(self) -> str:
        return socket.gethostname()

    def kernel(self) -> str:
        return platform.release()

    def is_admin(self) -> bool:
        geteuid = getattr(os, "geteuid", None)
        return bool(geteuid and geteuid() == 0)

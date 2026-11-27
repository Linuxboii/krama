"""Filesystem access relative to an audit root (``/`` or a mounted image)."""

from __future__ import annotations

import os
import stat
from pathlib import Path


class FS:
    # NTFS and friends cannot represent POSIX mode bits; os.lstat invents them.
    posix_modes = os.name == "posix"

    def __init__(self, root: str | os.PathLike = "/"):
        self.root = Path(root)

    def real(self, vpath: str) -> Path:
        """Map a virtual absolute path like /etc/passwd onto the audit root."""
        return self.root / vpath.lstrip("/")

    def exists(self, vpath: str) -> bool:
        return os.path.lexists(self.real(vpath))

    def is_dir(self, vpath: str) -> bool:
        return self.real(vpath).is_dir()

    def read(self, vpath: str) -> str | None:
        """File contents, or None if missing. PermissionError propagates."""
        try:
            return self.real(vpath).read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return None
        except IsADirectoryError:
            return None

    def listdir(self, vpath: str) -> list[str]:
        try:
            return sorted(os.listdir(self.real(vpath)))
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            return []

    def glob(self, vdir: str, suffix: str = "") -> list[str]:
        return [f"{vdir.rstrip('/')}/{name}" for name in self.listdir(vdir)
                if name.endswith(suffix) and not self.is_dir(f"{vdir.rstrip('/')}/{name}")]

    def mode(self, vpath: str) -> int:
        """st_mode of the path itself (symlinks are not followed)."""
        return os.lstat(self.real(vpath)).st_mode

    def walk(self, vdir: str, max_files: int = 200_000):
        """Yield (virtual_path, st_mode) for everything under vdir, without following links."""
        base = self.real(vdir)
        if not base.is_dir():
            return
        count = 0
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            rel = Path(dirpath).relative_to(self.root).as_posix()
            vbase = "/" + rel if rel != "." else ""
            for name in dirnames + filenames:
                vpath = f"{vbase}/{name}"
                try:
                    yield vpath, self.mode(vpath)
                except OSError:
                    continue
                count += 1
                if count >= max_files:
                    return


def is_world_writable(mode: int) -> bool:
    return bool(mode & stat.S_IWOTH)


def is_sticky(mode: int) -> bool:
    return bool(mode & stat.S_ISVTX)

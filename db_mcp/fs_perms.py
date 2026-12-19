"""Best-effort owner-only permissions for secrets and data dirs (POSIX)."""

from __future__ import annotations

import os
import stat
from pathlib import Path


def chmod_owner_only_file(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def chmod_owner_only_dir(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IRWXU)
    except OSError:
        pass


def secure_mkdir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    chmod_owner_only_dir(path)
    return path

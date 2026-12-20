"""Best-effort owner-only permissions for secrets and private data dirs (POSIX)."""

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


def secure_mkdir(path: Path, *, chmod_existing: bool = False) -> Path:
    """
    Create directory; apply 0700 only when newly created (or chmod_existing=True).

    Never silently tighten permissions on an existing shared parent (e.g. a
    user-supplied DB_MCP_SQLITE_PATH directory).
    """
    existed = path.exists()
    path.mkdir(parents=True, exist_ok=True)
    if (not existed) or chmod_existing:
        chmod_owner_only_dir(path)
    return path

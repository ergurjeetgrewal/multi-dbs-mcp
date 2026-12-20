"""Resolve install / data directories for both editable checkouts and pipx installs."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path


def _package_parent() -> Path:
    # db_mcp/paths.py → parent of the package (repo root or site-packages)
    return Path(__file__).resolve().parents[1]


def _looks_like_checkout(root: Path) -> bool:
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return False
    try:
        text = pyproject.read_text(encoding="utf-8")
    except OSError:
        return False
    # Distribution name is multi-dbs-mcp; accept legacy db-mcp for older checkouts.
    return (
        'name = "multi-dbs-mcp"' in text
        or "name = 'multi-dbs-mcp'" in text
        or 'name = "db-mcp"' in text
        or "name = 'db-mcp'" in text
    )


@lru_cache(maxsize=1)
def data_home() -> Path:
    """
    Directory for .env, control SQLite, and local config.

    Priority:
    1. DB_MCP_HOME
    2. Repo root when running from an editable checkout
    3. ~/.db-mcp for pip/pipx/uv installs
    """
    override = (os.environ.get("DB_MCP_HOME") or "").strip()
    if override:
        return Path(override).expanduser().resolve()

    pkg_parent = _package_parent()
    if _looks_like_checkout(pkg_parent):
        return pkg_parent

    return (Path.home() / ".db-mcp").resolve()


def ensure_data_home() -> Path:
    from db_mcp.fs_perms import secure_mkdir

    home = data_home()
    secure_mkdir(home)
    secure_mkdir(home / "data")
    return home


def example_seed_path() -> Path:
    """Bundled example seed (repo) or sibling of the package."""
    checkout = _package_parent() / "examples" / "infras.seed.example.yaml"
    if checkout.is_file():
        return checkout
    packaged = Path(__file__).resolve().parent / "examples" / "infras.seed.example.yaml"
    return packaged

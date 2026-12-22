from __future__ import annotations

from typing import Any

__all__ = ["DatabaseService"]


def __getattr__(name: str) -> Any:
    if name == "DatabaseService":
        from db_mcp.service.database import DatabaseService

        return DatabaseService
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

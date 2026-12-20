"""TLS / certificate defaults for database adapters (env-overridable)."""

from __future__ import annotations

import os


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return h in ("127.0.0.1", "localhost", "::1", "[::1]")


def postgres_sslmode(host: str) -> str:
    """
    libpq sslmode. Default prefer (encrypt when server offers).
    Override order: DB_MCP_PG_SSLMODE, then standard PGSSLMODE, else prefer.
    """
    override = _env("DB_MCP_PG_SSLMODE") or _env("PGSSLMODE")
    if override:
        return override.lower()
    return "prefer"


def mysql_ssl_kwargs(host: str) -> dict | None:
    """
    PyMySQL ssl= dict, or None to leave unencrypted.
    DB_MCP_MYSQL_SSL=disable|0|false → None
    DB_MCP_MYSQL_SSL=require → ssl={}
    Default: None on loopback, otherwise ssl={} (request TLS).
    """
    override = _env("DB_MCP_MYSQL_SSL").lower()
    if override in ("disable", "0", "false", "off", "no"):
        return None
    if override in ("require", "1", "true", "on", "yes"):
        return {}
    if is_loopback_host(host):
        return None
    return {}


def sqlserver_trust_server_certificate(host: str) -> bool:
    """
    TrustServerCertificate. Default false (validate cert).
    DB_MCP_SQLSERVER_TRUST_CERT=true to allow local/dev self-signed certs.
    Loopback defaults to true for local Docker SQL Server convenience.
    """
    override = _env("DB_MCP_SQLSERVER_TRUST_CERT").lower()
    if override in ("1", "true", "yes", "on"):
        return True
    if override in ("0", "false", "no", "off"):
        return False
    return is_loopback_host(host)

import os

from db_mcp.db.adapters.tls import (
    mysql_ssl_kwargs,
    postgres_sslmode,
    sqlserver_trust_server_certificate,
)


def test_postgres_sslmode_default_prefer(monkeypatch):
    monkeypatch.delenv("DB_MCP_PG_SSLMODE", raising=False)
    monkeypatch.delenv("PGSSLMODE", raising=False)
    assert postgres_sslmode("db.example.com") == "prefer"


def test_postgres_honors_pgsslmode(monkeypatch):
    monkeypatch.delenv("DB_MCP_PG_SSLMODE", raising=False)
    monkeypatch.setenv("PGSSLMODE", "verify-full")
    assert postgres_sslmode("db.example.com") == "verify-full"


def test_mysql_ssl_loopback_default_off(monkeypatch):
    monkeypatch.delenv("DB_MCP_MYSQL_SSL", raising=False)
    assert mysql_ssl_kwargs("127.0.0.1") is None
    assert mysql_ssl_kwargs("db.example.com") == {}


def test_sqlserver_trust_cert(monkeypatch):
    monkeypatch.delenv("DB_MCP_SQLSERVER_TRUST_CERT", raising=False)
    assert sqlserver_trust_server_certificate("127.0.0.1") is True
    assert sqlserver_trust_server_certificate("sql.prod.example") is False
    monkeypatch.setenv("DB_MCP_SQLSERVER_TRUST_CERT", "true")
    assert sqlserver_trust_server_certificate("sql.prod.example") is True

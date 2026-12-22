from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast  # Any used by load_config(auth_db=...)

import yaml

from db_mcp.auth.settings import load_auth_settings, load_dotenv_auth
from db_mcp.models import AuthMode, CatalogConfig, Engine, Infra, Limits, ResolverKind, Role
from db_mcp.safety.guards import LimitsConfig, parse_limits
from db_mcp.safety.hardening import HardeningConfig, parse_hardening
from db_mcp.safety.policy import PolicyConfig, parse_policy
from db_mcp.safety.review import ReviewConfig, parse_review

SUPPORTED_ENGINES: tuple[Engine, ...] = ("mysql", "postgres", "sqlserver")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class AppConfig:
    infras: dict[str, Infra]
    policy: PolicyConfig
    limits: LimitsConfig
    review: ReviewConfig
    hardening: HardeningConfig


def _env(name: str, *, required: bool = True, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    if value is None or value == "":
        if required:
            raise ConfigError(f"Missing required environment variable: {name}")
        return default
    return value


def _as_int(value: Any, fallback: int | None) -> int | None:
    if value is None:
        return fallback
    return int(value)


def _project_root() -> Path:
    from db_mcp.paths import data_home

    return data_home()


def _resolve_config_path() -> Path:
    """Policy/YAML path. With INFRA_SOURCE=db, prefer policy.yaml (infras live in SQLite)."""
    override = os.environ.get("DB_MCP_CONFIG")
    if override:
        path = Path(override).expanduser()
        if not path.is_file():
            raise ConfigError(f"DB_MCP_CONFIG file not found: {path}")
        return path
    root = _project_root()
    load_dotenv_auth()
    settings = load_auth_settings()
    # Checkout layout still ships config/ next to the package parent.
    pkg_parent = Path(__file__).resolve().parents[2]
    packaged_policy = Path(__file__).resolve().parent / "policy.yaml"
    if settings.infra_source == "db":
        candidates = [
            Path.cwd() / "config" / "policy.yaml",
            root / "config" / "policy.yaml",
            pkg_parent / "config" / "policy.yaml",
            Path.cwd() / "config" / "infras.yaml",
            root / "config" / "infras.yaml",
            packaged_policy,  # last: do not hide user infras/policy files
        ]
    else:
        candidates = [
            Path.cwd() / "config" / "infras.yaml",
            root / "config" / "infras.yaml",
            pkg_parent / "config" / "infras.yaml",
            Path.cwd() / "config" / "policy.yaml",
            root / "config" / "policy.yaml",
            Path.cwd() / "config" / "connections.yaml",
            packaged_policy,  # last: do not hide connections.yaml
        ]
    for path in candidates:
        if path.is_file():
            return path
    if settings.infra_source == "db":
        # Packaged / code defaults apply when no file exists (secure LimitsConfig defaults).
        return packaged_policy if packaged_policy.is_file() else root / "config" / "policy.yaml"
    raise ConfigError(
        "No infras/policy config found. Prefer DB_MCP_INFRA_SOURCE=db + Admin UI, "
        "or set DB_MCP_CONFIG."
    )


def _merge_limits(global_defaults: dict[str, Any], local: dict[str, Any] | None, engine: str) -> Limits:
    local = local or {}
    default_port = {"mysql": 3306, "postgres": 5432, "sqlserver": 1433}.get(engine)
    return Limits(
        timeout_ms=int(local.get("timeout_ms", global_defaults.get("timeout_ms", 1800000))),
        max_rows=int(local.get("max_rows", global_defaults.get("max_rows", 100))),
        server_max_rows=int(local.get("server_max_rows", global_defaults.get("server_max_rows", 1000))),
        port=_as_int(local.get("port", global_defaults.get("port")), default_port),
    )


def _parse_catalog(raw: dict[str, Any] | None) -> CatalogConfig | None:
    if not raw:
        return None
    forbid = tuple(str(x) for x in raw.get("forbid_columns") or [])
    return CatalogConfig(
        table=str(raw["table"]),
        id_column=str(raw["id_column"]),
        name_column=str(raw["name_column"]),
        server_column=str(raw["server_column"]),
        database_column=str(raw["database_column"]),
        port_column=str(raw["port_column"]) if raw.get("port_column") else None,
        ro_server_column=str(raw["ro_server_column"]) if raw.get("ro_server_column") else None,
        deleted_column=str(raw["deleted_column"]) if raw.get("deleted_column") else None,
        active_column=str(raw["active_column"]) if raw.get("active_column") else None,
        forbid_columns=forbid,
        tenant_auth=str(raw.get("tenant_auth") or "same_as_catalog"),
    )


def _load_policy_blocks(raw: dict[str, Any]) -> tuple[PolicyConfig, LimitsConfig, ReviewConfig, HardeningConfig, dict[str, Any]]:
    policy = parse_policy(raw.get("policy") if isinstance(raw.get("policy"), dict) else {})
    limits_cfg = parse_limits(raw.get("limits") if isinstance(raw.get("limits"), dict) else {})
    review_cfg = parse_review(raw.get("review") if isinstance(raw.get("review"), dict) else {})
    hardening_cfg = parse_hardening(raw.get("hardening") if isinstance(raw.get("hardening"), dict) else {})
    global_defaults = raw.get("defaults") or {}
    return policy, limits_cfg, review_cfg, hardening_cfg, global_defaults


def _load_infras_from_env_yaml(raw: dict[str, Any], global_defaults: dict[str, Any]) -> dict[str, Infra]:
    infras_raw = raw.get("infras")
    if not infras_raw:
        raise ConfigError(
            "Config has no infras: block. Use Admin UI / `multi-dbs-mcp-admin seed-infras` "
            "or set DB_MCP_INFRA_SOURCE=db."
        )
    out: dict[str, Infra] = {}
    for infra_id, entry in infras_raw.items():
        if not isinstance(entry, dict):
            raise ConfigError(f"Infra '{infra_id}' must be a mapping")
        engine = str(entry.get("engine", "")).lower()
        if engine not in SUPPORTED_ENGINES:
            raise ConfigError(
                f"Infra '{infra_id}' unsupported engine '{engine}'. Supported: {', '.join(SUPPORTED_ENGINES)}"
            )
        resolver = str(entry.get("resolver", "")).lower()
        if resolver not in ("direct", "catalog"):
            raise ConfigError(f"Infra '{infra_id}' resolver must be 'direct' or 'catalog'")
        role = str(entry.get("role", "read")).lower()
        if role not in ("read", "write"):
            raise ConfigError(f"Infra '{infra_id}' role must be read|write")
        auth = str(entry.get("auth", "password")).lower()
        if auth not in ("password", "windows"):
            raise ConfigError(f"Infra '{infra_id}' auth must be password|windows")
        host_env = str(entry.get("host_env") or "")
        database_env = str(entry.get("database_env") or "")
        user_env = str(entry.get("user_env") or "")
        password_env = str(entry.get("password_env") or "")
        if not host_env:
            raise ConfigError(f"Infra '{infra_id}' requires host_env")
        if not database_env:
            raise ConfigError(f"Infra '{infra_id}' requires database_env")
        host = _env(host_env, required=True)
        database = _env(database_env, required=True)
        assert host and database
        user: str | None = None
        password: str | None = None
        if auth == "password":
            if not user_env or not password_env:
                raise ConfigError(f"Infra '{infra_id}' auth=password requires user_env and password_env")
            user = _env(user_env, required=True)
            password = _env(password_env, required=True)
        else:
            if user_env:
                user = _env(user_env, required=False)
            if password_env:
                password = _env(password_env, required=False)
        catalog = _parse_catalog(entry.get("catalog"))
        if resolver == "catalog" and catalog is None:
            raise ConfigError(f"Infra '{infra_id}' resolver=catalog requires catalog: block")
        limits = _merge_limits(global_defaults, entry.get("defaults"), engine)
        out[infra_id] = Infra(
            id=infra_id,
            engine=cast(Engine, engine),
            resolver=cast(ResolverKind, resolver),
            environment=str(entry.get("environment") or "unknown"),
            role=cast(Role, role),
            auth=cast(AuthMode, auth),
            host=host,
            database=database,
            user=user,
            password=password,
            limits=limits,
            catalog=catalog,
            host_env=host_env,
            user_env=user_env,
            password_env=password_env,
            database_env=database_env,
        )
    return out


def load_config(path: Path | None = None, *, auth_db: Any | None = None) -> AppConfig:
    load_dotenv_auth()
    settings = load_auth_settings()
    config_path = path or _resolve_config_path()
    if config_path.is_file():
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    else:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError("Config root must be a mapping")

    # Merge SQLite Admin policy overrides over YAML defaults when control DB is available.
    try:
        from db_mcp.auth.db import AuthDatabase
        from db_mcp.config.policy_overrides import deep_merge, get_overrides_raw

        db = auth_db if auth_db is not None else AuthDatabase(settings)
        try:
            db.migrate_control_db()
        except Exception:
            pass
        overrides = get_overrides_raw(db)
        if overrides:
            raw = deep_merge(raw, overrides)
    except Exception:
        pass

    policy, limits_cfg, review_cfg, hardening_cfg, global_defaults = _load_policy_blocks(raw)

    if settings.infra_source == "db":
        from db_mcp.admin.infra_store import InfraStore
        from db_mcp.auth.db import AuthDatabase

        control_db = auth_db if auth_db is not None else AuthDatabase(settings)
        control_db.init_schema()
        store = InfraStore(control_db, settings)
        infras = store.load_infras(global_defaults=global_defaults)
    else:
        infras = _load_infras_from_env_yaml(raw, global_defaults)

    return AppConfig(
        infras=infras,
        policy=policy,
        limits=limits_cfg,
        review=review_cfg,
        hardening=hardening_cfg,
    )


def load_infras(path: Path | None = None) -> dict[str, Infra]:
    return load_config(path).infras

"""Create/update local .env — generate DB_MCP_CREDS_KEY when missing."""

from __future__ import annotations

import os
import re
import socket
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from db_mcp.auth.crypto import generate_creds_key
from db_mcp.fs_perms import chmod_owner_only_dir, chmod_owner_only_file, secure_mkdir
from db_mcp.paths import data_home, ensure_data_home


def _decode_env_scalar(raw: str) -> str:
    """Strip whitespace and one layer of matching quotes from a .env value."""
    value = (raw or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1].strip()
    return value


def display_bind_host(host: str) -> str:
    """Host suitable for a browser URL (map wildcard binds to loopback)."""
    value = _decode_env_scalar(host) or "127.0.0.1"
    if value in ("0.0.0.0", "::", "[::]"):
        return "127.0.0.1"
    if value.startswith("[") and value.endswith("]") and len(value) > 2:
        return value[1:-1]
    return value


def url_authority_host(host: str) -> str:
    """Host for URL authority; bracket IPv6 literals without double-bracketing."""
    value = display_bind_host(host)
    if ":" in value:
        return f"[{value}]"
    return value


def admin_ui_url(host: str | None = None, port: int | str | None = None) -> str:
    """Final Admin UI URL from host/port (env defaults when omitted)."""
    raw_host = host if host is not None else os.environ.get("DB_MCP_HOST", "127.0.0.1")
    raw_port = port if port is not None else os.environ.get("DB_MCP_PORT", "8000")
    try:
        port_i = int(_decode_env_scalar(str(raw_port)) or "8000")
    except ValueError:
        port_i = 8000
    return f"http://{url_authority_host(str(raw_host))}:{port_i}/admin"


def persist_admin_url(
    host: str,
    port: int | str,
    *,
    project_root: Path | None = None,
    overwrite: bool = True,
) -> Path:
    """
    Write the final Admin URL to `<data-home>/admin.url`.

    When overwrite=False, leave an existing file alone (runtime discovery from a
    live MCP/HTTP process should not be replaced by ensure-env defaults).
    """
    root = Path(project_root) if project_root else ensure_data_home()
    secure_mkdir(root)
    path = root / "admin.url"
    if path.is_file() and not overwrite:
        return path
    payload = admin_ui_url(host, port) + "\n"
    # Same-directory temp + replace so concurrent readers never see a truncated file.
    fd, tmp_name = tempfile.mkstemp(prefix="admin.url.", suffix=".tmp", dir=root)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        chmod_owner_only_file(path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def read_admin_url(*, project_root: Path | None = None) -> dict[str, str]:
    """
    Resolve Admin URL from admin.url file, else .env / process env.

    Returns keys: url, host, port, source, reachable ("true"/"false").
    """
    root = Path(project_root) if project_root else data_home()
    url_path = root / "admin.url"
    env_path = root / ".env"
    host = os.environ.get("DB_MCP_HOST", "127.0.0.1")
    port = os.environ.get("DB_MCP_PORT", "8000")
    source = "env"

    if url_path.is_file():
        raw = url_path.read_text(encoding="utf-8").strip()
        if raw:
            # Prefer live file, but still parse host/port from .env when present.
            source = "admin.url"
            url = raw
            host, port = _host_port_from_url(url, host, port)
            return {
                "url": url,
                "host": host,
                "port": str(port),
                "source": source,
                "reachable": str(admin_url_reachable(url)).lower(),
                "path": str(url_path),
            }

    if env_path.is_file():
        env_text = env_path.read_text(encoding="utf-8")
        host_m = re.search(r"(?m)^\s*DB_MCP_HOST\s*=\s*(.*)$", env_text)
        port_m = re.search(r"(?m)^\s*DB_MCP_PORT\s*=\s*(.*)$", env_text)
        if host_m:
            host = _decode_env_scalar(host_m.group(1)) or host
        if port_m:
            port = _decode_env_scalar(port_m.group(1)) or port
        source = ".env"

    host = display_bind_host(host)
    port = _decode_env_scalar(str(port)) or "8000"
    url = admin_ui_url(host, port)
    return {
        "url": url,
        "host": host,
        "port": port,
        "source": source,
        "reachable": str(admin_url_reachable(url)).lower(),
        "path": str(url_path if url_path.is_file() else env_path),
    }


def _host_port_from_url(url: str, fallback_host: str, fallback_port: str) -> tuple[str, str]:
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        host = parsed.hostname or fallback_host
        port = str(parsed.port or fallback_port)
        return host, port
    except Exception:
        return fallback_host, fallback_port


def admin_url_reachable(url: str, *, timeout_s: float = 0.6) -> bool:
    """True when Admin responds (any HTTP status from the local server)."""
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as resp:
            return 200 <= getattr(resp, "status", 200) < 500
    except urllib.error.HTTPError as exc:
        return 200 <= exc.code < 500
    except Exception:
        return False


def upsert_env_value(
    key: str,
    value: str,
    *,
    project_root: Path | None = None,
) -> Path:
    """Set or replace KEY=value in data-home `.env` (creates file if needed)."""
    root = project_root or data_home()
    env_path = root / ".env"
    if not env_path.is_file():
        ensure_env_file(project_root=root)
    text = env_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    key_re = re.compile(rf"^(\s*{re.escape(key)}\s*=\s*)(.*)$")
    found = False
    out: list[str] = []
    for line in lines:
        m = key_re.match(line)
        if m:
            found = True
            out.append(f"{m.group(1)}{value}")
            continue
        out.append(line)
    if not found:
        out.append(f"{key}={value}")
    new_text = "\n".join(out)
    if not new_text.endswith("\n"):
        new_text += "\n"
    env_path.write_text(new_text, encoding="utf-8")
    chmod_owner_only_file(env_path)
    return env_path


def port_is_free(host: str, port: int) -> bool:
    """True when nothing is accepting on host:port (Windows-safe; no SO_REUSEADDR)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.35)
        try:
            sock.connect((host, port))
        except OSError:
            return True
        return False


def allocate_listen_port(host: str, preferred: int) -> int:
    """Use preferred port when free; otherwise bind :0 and return an ephemeral port."""
    bind_host = _decode_env_scalar(host)
    if bind_host in ("", "0.0.0.0", "::", "[::]"):
        bind_host = "127.0.0.1"
    if preferred > 0 and port_is_free(bind_host, preferred):
        return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((bind_host, 0))
        return int(sock.getsockname()[1])


def ensure_env_file(
    *,
    project_root: Path | None = None,
    preferred_port: int | None = None,
    allocate_port: bool = False,
) -> dict[str, str]:
    """
    Ensure `.env` exists with a real Fernet key and INFRA_SOURCE=db.

    - Copies from `.env.example` when `.env` is missing (checkout only)
    - Generates DB_MCP_CREDS_KEY when blank/missing (never overwrites a set key)
    - Forces DB_MCP_INFRA_SOURCE=db
    - Ensures DB_MCP_HOST / DB_MCP_PORT defaults
    - When allocate_port=True (init), picks a free Admin port if preferred is busy
    """
    root = Path(project_root) if project_root else ensure_data_home()
    secure_mkdir(root)
    secure_mkdir(root / "data")
    env_path = root / ".env"
    example = root / ".env.example"
    # Also try package checkout example when data home is ~/.db-mcp
    if not example.is_file():
        from db_mcp.paths import _package_parent

        alt = _package_parent() / ".env.example"
        if alt.is_file():
            example = alt

    created = False
    key_generated = False
    port_allocated = False

    if not env_path.is_file():
        if example.is_file():
            text = example.read_text(encoding="utf-8")
        else:
            text = (
                "DB_MCP_CREDS_KEY=\n"
                "DB_MCP_INFRA_SOURCE=db\n"
                "DB_MCP_HOST=127.0.0.1\n"
                "DB_MCP_PORT=8000\n"
            )
        env_path.write_text(text, encoding="utf-8")
        chmod_owner_only_file(env_path)
        created = True

    text = env_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    key_re = re.compile(r"^(\s*DB_MCP_CREDS_KEY\s*=\s*)(.*)$")
    source_re = re.compile(r"^(\s*DB_MCP_INFRA_SOURCE\s*=\s*)(.*)$")
    host_re = re.compile(r"^(\s*DB_MCP_HOST\s*=\s*)(.*)$")
    port_re = re.compile(r"^(\s*DB_MCP_PORT\s*=\s*)(.*)$")

    found_key = False
    found_source = False
    found_host = False
    found_port = False
    host_value = "127.0.0.1"
    port_value = "8000"
    out: list[str] = []
    for line in lines:
        km = key_re.match(line)
        if km:
            found_key = True
            current = km.group(2).strip().strip('"').strip("'")
            if not current:
                line = f"{km.group(1)}{generate_creds_key()}"
                key_generated = True
            out.append(line)
            continue
        sm = source_re.match(line)
        if sm:
            found_source = True
            out.append(f"{sm.group(1)}db")
            continue
        hm = host_re.match(line)
        if hm:
            found_host = True
            current = _decode_env_scalar(hm.group(2))
            host_value = current or "127.0.0.1"
            out.append(line if hm.group(2).strip() else f"{hm.group(1)}127.0.0.1")
            continue
        pm = port_re.match(line)
        if pm:
            found_port = True
            current = _decode_env_scalar(pm.group(2))
            port_value = current or "8000"
            out.append(line if pm.group(2).strip() else f"{pm.group(1)}8000")
            continue
        out.append(line)

    if not found_key:
        out.append(f"DB_MCP_CREDS_KEY={generate_creds_key()}")
        key_generated = True
    if not found_source:
        out.append("DB_MCP_INFRA_SOURCE=db")
    if not found_host:
        out.append("DB_MCP_HOST=127.0.0.1")
        host_value = "127.0.0.1"
    if not found_port:
        out.append("DB_MCP_PORT=8000")
        port_value = "8000"

    # Keep bind host as configured (0.0.0.0 / ::); URL helpers map for browsers.
    port_value = _decode_env_scalar(port_value) or "8000"
    # Init / explicit --port owns discovery metadata; plain ensure-env must not
    # clobber a runtime admin.url written by a live MCP/HTTP process.
    overwrite_admin_url = bool(allocate_port or preferred_port is not None)

    if overwrite_admin_url:
        try:
            preferred = int(
                preferred_port if preferred_port is not None else port_value
            )
        except ValueError:
            preferred = 8000
        free_port = allocate_listen_port(host_value, preferred)
        rewritten = []
        port_line_done = False
        for line in out:
            pm = port_re.match(line)
            if pm:
                rewritten.append(f"{pm.group(1)}{free_port}")
                port_line_done = True
            else:
                rewritten.append(line)
        if not port_line_done:
            rewritten.append(f"DB_MCP_PORT={free_port}")
        out = rewritten
        if free_port != preferred:
            port_allocated = True
        port_value = str(free_port)

    new_text = "\n".join(out)
    if not new_text.endswith("\n"):
        new_text += "\n"
    env_path.write_text(new_text, encoding="utf-8")
    chmod_owner_only_file(env_path)
    # Only tighten dedicated data/ subdir when we own the layout; never chmod an
    # existing checkout or shared parent (see secure_mkdir).
    data_dir = root / "data"
    if data_dir.is_dir():
        # Apply 0700 only for ~/.db-mcp style homes, not editable checkouts.
        from db_mcp.paths import _looks_like_checkout

        if not _looks_like_checkout(root):
            chmod_owner_only_dir(data_dir)

    url_path = persist_admin_url(
        host_value,
        port_value,
        project_root=root,
        overwrite=overwrite_admin_url,
    )
    display_host = display_bind_host(host_value)
    display_port = port_value
    if not overwrite_admin_url and url_path.is_file():
        saved = read_admin_url(project_root=root)
        # Prefer the preserved runtime URL for CLI display when present.
        if saved.get("source") == "admin.url":
            display_host = saved["host"]
            display_port = saved["port"]

    return {
        "path": str(env_path),
        "created": str(created).lower(),
        "key_generated": str(key_generated).lower(),
        "host": display_host,
        "port": display_port,
        "port_reallocated": str(port_allocated).lower(),
        "data_home": str(root),
        "admin_url": admin_ui_url(display_host, display_port),
        "admin_url_path": str(url_path),
    }

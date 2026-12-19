"""CSRF + Host/Origin checks for the local Admin UI."""

from __future__ import annotations

import hmac
import os
import secrets
from urllib.parse import urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, Response

_CSRF_COOKIE = "db_mcp_admin_csrf"


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def csrf_cookie_name() -> str:
    return _CSRF_COOKIE


def is_loopback_host_header(host: str) -> bool:
    raw = (host or "").strip().lower()
    if not raw:
        return False
    hostname = raw.split(":")[0].strip("[]")
    return hostname in ("127.0.0.1", "localhost", "::1") or hostname.endswith(".localhost")


def request_host_allowed(request: Request) -> bool:
    host = request.headers.get("host") or ""
    if is_loopback_host_header(host):
        return True
    allow = (os.environ.get("DB_MCP_ADMIN_HOST_ALLOWLIST") or "").strip()
    if not allow:
        return False
    hostname = host.split(":")[0].strip("[]").lower()
    allowed = {h.strip().lower() for h in allow.split(",") if h.strip()}
    return hostname in allowed


def origin_allowed(request: Request) -> bool:
    """Reject cross-site form posts (DNS rebinding / CSRF)."""
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    host = request.headers.get("host") or ""
    if origin:
        parsed = urlparse(origin)
        return is_loopback_host_header(parsed.netloc or "") or (
            bool(host) and (parsed.netloc or "").lower() == host.lower()
        )
    if referer:
        parsed = urlparse(referer)
        return is_loopback_host_header(parsed.netloc or "") or (
            bool(host) and (parsed.netloc or "").lower() == host.lower()
        )
    # No Origin/Referer: allow only when Host is loopback (same-machine tools).
    return is_loopback_host_header(host)


def ensure_csrf_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        _CSRF_COOKIE,
        token,
        httponly=True,
        samesite="strict",
        path="/",
    )


def csrf_token_for_request(request: Request) -> str:
    existing = request.cookies.get(_CSRF_COOKIE)
    if existing:
        return existing
    return new_csrf_token()


def validate_mutating_request(request: Request, form_csrf: str | None) -> str | None:
    """Return error message if the mutating request should be rejected."""
    if not request_host_allowed(request):
        return "Rejected: Host header is not loopback (set DB_MCP_ADMIN_HOST_ALLOWLIST if needed)."
    if not origin_allowed(request):
        return "Rejected: Origin/Referer is not allowed for Admin mutations."
    cookie = request.cookies.get(_CSRF_COOKIE) or ""
    submitted = (form_csrf or "").strip()
    if not cookie or not submitted or not hmac.compare_digest(cookie, submitted):
        return "Rejected: invalid CSRF token. Reload the Admin page and retry."
    return None


def forbidden_html(message: str) -> HTMLResponse:
    body = f"<html><body><h1>Forbidden</h1><p>{message}</p></body></html>"
    return HTMLResponse(body, status_code=403)

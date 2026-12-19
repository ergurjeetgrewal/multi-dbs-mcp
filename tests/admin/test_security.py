from starlette.requests import Request

from db_mcp.admin.security import (
    host_header_hostname,
    is_loopback_host_header,
    origin_allowed,
    request_host_allowed,
    validate_mutating_request,
)


def _request(headers: dict[str, str], cookies: dict[str, str] | None = None) -> Request:
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/admin/infras/new",
        "raw_path": b"/admin/infras/new",
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }
    req = Request(scope)
    if cookies:
        # Starlette reads cookies from headers
        cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies.items())
        scope["headers"].append((b"cookie", cookie_hdr.encode()))
        req = Request(scope)
    return req


def test_loopback_host():
    assert is_loopback_host_header("127.0.0.1:8000")
    assert is_loopback_host_header("localhost")
    assert is_loopback_host_header("[::1]:8000")
    assert is_loopback_host_header("[::1]")
    assert host_header_hostname("[::1]:8000") == "::1"
    assert not is_loopback_host_header("evil.example:8000")


def test_origin_and_csrf_validation():
    token = "csrf-token-value"
    req = _request(
        {
            "host": "127.0.0.1:8000",
            "origin": "http://127.0.0.1:8000",
            "cookie": f"db_mcp_admin_csrf={token}",
        }
    )
    assert request_host_allowed(req)
    assert origin_allowed(req)
    assert validate_mutating_request(req, token) is None
    assert validate_mutating_request(req, "wrong") is not None


def test_evil_host_rejected():
    req = _request({"host": "evil.example", "origin": "http://evil.example"})
    assert not request_host_allowed(req)


def test_malformed_origin_rejected():
    req = _request({"host": "127.0.0.1:8000", "origin": "http://[bad"})
    assert not origin_allowed(req)


def test_non_ascii_csrf_rejected():
    token = "csrf-token-value"
    req = _request(
        {
            "host": "127.0.0.1:8000",
            "origin": "http://127.0.0.1:8000",
            "cookie": f"db_mcp_admin_csrf={token}",
        }
    )
    assert validate_mutating_request(req, "é") is not None

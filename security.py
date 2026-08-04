"""Security layer for echo-compliance-auditor — vault secrets, authz, validation.

Secrets load order (no hardcoded credential defaults in production paths):
  non-empty environment (systemd EnvironmentFile) → vault (service
  ``echo-compliance-auditor`` / postgres aliases) → sovereign key file
  (API key only).

Authz tiers (ENDPOINT_AUTH):
  public  — root, health, version, probe helpers used by POL-* checks
  read    — policies/findings/scores/dashboard/report/stats/runs
  write   — finding updates
  admin   — policy mutate, seed, audit run, waivers

SQL: all user-controlled values use psycopg2 ``%s`` placeholders only.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime
from typing import TypeAlias, TypedDict

from fastapi import Header, HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

logger = logging.getLogger("echo_compliance_auditor.security")

# --- Strict typing surface (no typing.Any) ---
JsonScalar: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = "JsonScalar | list[JsonValue] | dict[str, JsonValue]"
ApiDict: TypeAlias = dict[str, object]
AuthPrincipal: TypeAlias = str


class AuthContext(TypedDict, total=False):
    authenticated: bool
    tier: str
    principal: AuthPrincipal
    endpoint: str


class PgConnectKwargs(TypedDict):
    host: str
    port: int
    user: str
    password: str
    dbname: str
    connect_timeout: int
    application_name: str


class SecurityStatus(TypedDict):
    ok: bool
    service: str
    version: str
    authz_endpoints: int
    tiers: list[str]
    trust_loopback: bool
    dev_mode: bool
    api_key_configured: bool
    pg_password_configured: bool
    vault_service: str
    controls: list[str]


VAULT_SERVICE = "echo-compliance-auditor"
SDK_GATE_URL = os.environ.get("SDK_GATE_URL", os.environ.get("ECHO_SDK_GATE_URL", "http://127.0.0.1:8000"))
VAULT_URL = os.environ.get("VAULT_API_URL", os.environ.get("ECHO_VAULT_URL", ""))
DEV_MODE_ENV = "ECHO_COMPLIANCE_AUDITOR_DEV_MODE"
TRUST_LOOPBACK_ENV = "ECHO_COMPLIANCE_AUDITOR_TRUST_LOOPBACK"
SKIP_VAULT_ENV = "ECHO_COMPLIANCE_AUDITOR_SKIP_VAULT"
HOST_VAULT_PATH = os.environ.get(
    "ECHO_HOST_VAULT",
    os.environ.get("ECHO_VAULT_PATH", "/home/forge/master_vault.db"),
)
# Version lives in version.py so large rewrites of this file cannot drop SERVICE_VERSION
# mid-deploy (incident #6201: ImportError cannot import name SERVICE_VERSION).
# Lineage: v1.1.0-security → v1.2.0-security-typed → v1.3.0-security-typed-harden → v1.5.1
try:
    from version import SERVICE_VERSION as SERVICE_VERSION
except ImportError:  # pragma: no cover - version.py always ships with the tree
    SERVICE_VERSION = "1.5.1-security-typed-harden"

API_KEY_ENVS = (
    "ECHO_COMPLIANCE_AUDITOR_API_KEY",
    "ECHO_API_KEY",
    "SOVEREIGN_KEY",
    "ADMIN_KEY",
)
PG_PASSWORD_ENVS = (
    "ECHO_COMPLIANCE_AUDITOR_PG_PASSWORD",
    "PGPASSWORD",
)

AUTH_PUBLIC = "public"
AUTH_READ = "read"
AUTH_WRITE = "write"
AUTH_ADMIN = "admin"

ENDPOINT_AUTH: dict[str, str] = {
    "root": AUTH_PUBLIC,
    "health": AUTH_PUBLIC,
    "healthz": AUTH_PUBLIC,
    "ready": AUTH_PUBLIC,
    "status": AUTH_PUBLIC,
    "metrics": AUTH_PUBLIC,
    "prometheus": AUTH_PUBLIC,
    "version": AUTH_PUBLIC,
    "test_auth": AUTH_WRITE,  # POL-001 expects 401 without key on mutating probe
    "not_found_probe": AUTH_PUBLIC,
    "stats": AUTH_READ,
    "policies.list": AUTH_READ,
    "policies.get": AUTH_READ,
    "policies.create": AUTH_ADMIN,
    "policies.update": AUTH_ADMIN,
    "policies.seed": AUTH_ADMIN,
    "audit.runs.list": AUTH_READ,
    "audit.run.get": AUTH_READ,
    "audit.run": AUTH_ADMIN,
    "findings.list": AUTH_READ,
    "findings.get": AUTH_READ,
    "findings.update": AUTH_WRITE,
    "findings.waive": AUTH_ADMIN,
    "scores.list": AUTH_READ,
    "scores.get": AUTH_READ,
    "dashboard": AUTH_READ,
    "report": AUTH_READ,
    "security.status": AUTH_ADMIN,
}

ID_RE = re.compile(r"^[a-zA-Z0-9_.:\-]{1,128}$")
SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9._\-]{1,128}$")
SAFE_NAME_RE = re.compile(r"^[\w\s\-\.'&,/()+@]{1,200}$", re.UNICODE)

SEVERITY_WHITELIST = frozenset({"critical", "high", "medium", "low"})
CATEGORY_WHITELIST = frozenset({"security", "config", "performance", "naming", "logging", "compliance"})
CHECK_TYPE_WHITELIST = frozenset({"http_probe", "code_pattern", "config_check"})
FINDING_STATUS_WHITELIST = frozenset({"open", "acknowledged", "resolved", "waived"})
FINDING_TYPE_WHITELIST = frozenset({"violation", "warning", "info"})
RUN_TYPE_WHITELIST = frozenset({"manual", "scheduled", "targeted", "weekly", "daily"})

SECURITY_RESPONSE_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-XSS-Protection": "0",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "X-Echo-Service": "echo-compliance-auditor",
    "X-Echo-Security": SERVICE_VERSION,
}

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "0:0:0:0:0:0:0:1", "testclient"})

_secret_cache: dict[str, tuple[str, float]] = {}
_CACHE_TTL = 300.0
_NEGATIVE_CACHE_TTL = 15.0

_PATH_ENDPOINT_MAP: list[tuple[re.Pattern[str], str, frozenset[str]]] = [
    (re.compile(r"^/$"), "root", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/health$"), "health", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/healthz$"), "healthz", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/ready$"), "ready", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/status$"), "status", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/metrics$"), "metrics", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/metrics/prometheus$"), "metrics", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/metrics/json$"), "metrics", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/prometheus$"), "prometheus", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/version$"), "version", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/stats$"), "stats", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/test-auth$"), "test_auth", frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})),
    (
        re.compile(r"^/this-path-should-not-exist-404-test$"),
        "not_found_probe",
        frozenset({"GET", "HEAD"}),
    ),
    (re.compile(r"^/policies$"), "policies.list", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/policies$"), "policies.create", frozenset({"POST"})),
    (re.compile(r"^/policies/seed$"), "policies.seed", frozenset({"POST"})),
    (re.compile(r"^/policies/[^/]+$"), "policies.get", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/policies/[^/]+$"), "policies.update", frozenset({"PUT", "PATCH"})),
    (re.compile(r"^/audit/runs$"), "audit.runs.list", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/audit/runs/[^/]+$"), "audit.run.get", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/audit/run$"), "audit.run", frozenset({"POST"})),
    (re.compile(r"^/findings$"), "findings.list", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/findings/[^/]+$"), "findings.get", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/findings/[^/]+$"), "findings.update", frozenset({"PUT", "PATCH"})),
    (re.compile(r"^/findings/[^/]+/waiver$"), "findings.waive", frozenset({"POST"})),
    (re.compile(r"^/scores$"), "scores.list", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/scores/[^/]+$"), "scores.get", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/dashboard$"), "dashboard", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/report$"), "report", frozenset({"GET", "HEAD"})),
    (re.compile(r"^/security/status$"), "security.status", frozenset({"GET", "HEAD"})),
]


def _cache_get(key: str) -> str | None:
    entry = _secret_cache.get(key)
    if not entry:
        return None
    value, expires = entry
    if time.time() > expires:
        _secret_cache.pop(key, None)
        return None
    return value


def _cache_put(key: str, value: str, *, ttl: float | None = None) -> None:
    _secret_cache[key] = (value, time.time() + (ttl if ttl is not None else _CACHE_TTL))


def clear_secret_cache() -> None:
    """Test helper — drop all cached secrets."""
    _secret_cache.clear()


def _dev_mode() -> bool:
    return os.environ.get(DEV_MODE_ENV, "") in ("1", "true", "yes")


def trust_loopback() -> bool:
    """Loopback is never an authentication credential."""
    return False


def _skip_vault() -> bool:
    return os.environ.get(SKIP_VAULT_ENV, "") in ("1", "true", "yes")


def secure_compare(a: str | None, b: str | None) -> bool:
    """Constant-time string compare resistant to length-oracle timing attacks."""
    if a is None or b is None:
        return False
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    ha = hashlib.sha256(a.encode("utf-8", errors="replace")).digest()
    hb = hashlib.sha256(b.encode("utf-8", errors="replace")).digest()
    return hmac.compare_digest(ha, hb)


def escape_log_field(value: str, max_len: int = 120) -> str:
    cleaned = re.sub(r"[\r\n\t]", " ", str(value))[:max_len]
    return cleaned


def escape_html(value: str | None, max_len: int = 8000) -> str | None:
    if value is None:
        return None
    text = str(value)
    if len(text) > max_len:
        text = text[:max_len]
    return html.escape(text, quote=True)


def _load_sovereign_key() -> str:
    cached = _cache_get("ECHO_API_KEY")
    if cached is not None:
        return cached
    for env_name in API_KEY_ENVS:
        val = os.environ.get(env_name, "")
        if val:
            _cache_put("ECHO_API_KEY", val)
            return val
    for path in (
        "/home/forge/.echo_sovereign_key",
        os.path.expanduser("~/.echo_sovereign_key"),
        "/etc/echo/sovereign_key",
    ):
        try:
            with open(path, encoding="utf-8") as fh:
                raw = fh.read().strip()
                if raw.startswith("SOVEREIGN_KEY="):
                    val = raw.split("=", 1)[1].strip()
                else:
                    val = raw
                    for line in raw.splitlines():
                        if line.startswith("SOVEREIGN_KEY="):
                            val = line.split("=", 1)[1].strip()
                            break
                if val:
                    _cache_put("ECHO_API_KEY", val)
                    return val
        except OSError:
            continue
    return ""


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: Mapping[str, object] | None = None,
    timeout: int = 6,
) -> tuple[int, object]:
    data = json.dumps(dict(body) if body is not None else None).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            if not raw:
                return int(resp.status), {}
            parsed: object = json.loads(raw)
            return int(resp.status), parsed
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        try:
            parsed_err: object = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed_err = {"error": raw[:200]}
        return int(exc.code), parsed_err
    except Exception as exc:  # noqa: BLE001
        logger.warning("http %s %s failed: %s", method, escape_log_field(url, 120), type(exc).__name__)
        return 0, {}


def _sdk_invoke(capability: str, params: Mapping[str, object], timeout: int = 3) -> object | None:
    if _skip_vault():
        return None
    api_key_val = _load_sovereign_key()
    if not api_key_val:
        return None
    status, data = _http_json(
        f"{SDK_GATE_URL.rstrip('/')}/sdk/invoke",
        method="POST",
        headers={"X-Echo-API-Key": api_key_val, "Content-Type": "application/json"},
        body={"envelope_version": 1, "capability": capability, "params": dict(params)},
        timeout=timeout,
    )
    if status and status < 300 and isinstance(data, dict) and data.get("status") == "ok":
        result_obj: object = data.get("result") or {}
        if isinstance(result_obj, dict) and "body" in result_obj:
            body_val: object = result_obj.get("body")
            return body_val
        return result_obj
    return None


def _local_vault_get(service: str, key_name: str | None = None) -> str:
    """Read-only lookup from local master_vault.db (never writes vault)."""
    path = HOST_VAULT_PATH
    if not path or not os.path.exists(path):
        return ""
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2.0)
        try:
            for sql, args in (
                (
                    "SELECT secret FROM credentials WHERE service=? AND username=? LIMIT 1",
                    (service, key_name or "password"),
                ),
                (
                    "SELECT secret FROM credentials WHERE service=? AND username=? LIMIT 1",
                    (service, key_name or "PGPASSWORD"),
                ),
                (
                    "SELECT secret FROM credentials WHERE service=? LIMIT 1",
                    (service,),
                ),
            ):
                try:
                    row = con.execute(sql, args).fetchone()
                except sqlite3.Error:
                    continue
                if row and row[0]:
                    return str(row[0])
        finally:
            con.close()
    except Exception as exc:  # noqa: BLE001
        logger.debug("local vault lookup failed: %s", type(exc).__name__)
    return ""


def vault_read_secret(service: str, key_name: str | None = None) -> str:
    """Read a secret from Echo Vault (SDK caps then optional HTTP/sqlite)."""
    cache_key = f"vault:{service}:{key_name or '*'}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    for capability, params in (
        (
            "echo.vault.get",
            {"command": "get", "service": service, "key_name": key_name},
        ),
        (
            "vault.read_secret",
            {"command": "read_secret", "service": service, "key_name": key_name},
        ),
    ):
        body = _sdk_invoke(capability, params, timeout=3)
        if isinstance(body, dict):
            for field in (key_name, "secret", "password", "api_key", "value", "dsn"):
                if field and body.get(field):
                    val = str(body[field])
                    _cache_put(cache_key, val)
                    return val
            creds = body.get("credentials")
            if isinstance(creds, dict) and key_name and creds.get(key_name):
                val = str(creds[key_name])
                _cache_put(cache_key, val)
                return val

    if VAULT_URL:
        url = f"{VAULT_URL.rstrip('/')}/credentials/{urllib.parse.quote(service)}"
        if key_name:
            url += f"/{urllib.parse.quote(key_name)}"
        status, data = _http_json(
            url,
            headers={"X-Echo-API-Key": _load_sovereign_key()},
            timeout=4,
        )
        if status and status < 300 and isinstance(data, dict):
            for field in ("secret", "password", "api_key", "value", "dsn", key_name or ""):
                if field and data.get(field):
                    val = str(data[field])
                    _cache_put(cache_key, val)
                    return val

    local = _local_vault_get(service, key_name)
    if local:
        _cache_put(cache_key, local)
        return local

    _cache_put(cache_key, "", ttl=_NEGATIVE_CACHE_TTL)
    return ""


def load_secret(name: str, *, env_names: tuple[str, ...] = (), vault_key: str | None = None) -> str:
    """Resolve a secret: env (EnvironmentFile) → vault → empty.

    Never returns hardcoded defaults.
    """
    cache_key = f"secret:{name}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    for env_name in env_names or (name,):
        val = os.environ.get(env_name, "")
        if val:
            _cache_put(cache_key, val)
            return val

    vk = vault_key or name
    val = vault_read_secret(VAULT_SERVICE, vk)
    if val:
        _cache_put(cache_key, val)
        return val

    for alt_service in ("postgres", "echo-postgres", "echo", "echo-compliance"):
        val = vault_read_secret(alt_service, vk)
        if val:
            _cache_put(cache_key, val)
            return val

    _cache_put(cache_key, "", ttl=_NEGATIVE_CACHE_TTL)
    return ""


def api_key() -> str:
    """Service API key (env/vault/sovereign file)."""
    cached = _cache_get("AUDITOR_API_KEY")
    if cached is not None:
        return cached
    val = load_secret(
        "ECHO_COMPLIANCE_AUDITOR_API_KEY",
        env_names=API_KEY_ENVS,
        vault_key="ECHO_API_KEY",
    )
    if not val:
        val = _load_sovereign_key()
    if val:
        _cache_put("AUDITOR_API_KEY", val)
    return val


def pg_password() -> str:
    """Postgres password from env/vault — no hardcoded default."""
    return load_secret(
        "PGPASSWORD",
        env_names=PG_PASSWORD_ENVS,
        vault_key="PGPASSWORD",
    )


def pg_config() -> PgConnectKwargs:
    """Build psycopg2 connect kwargs; password required from vault/env."""
    password = pg_password()
    if not password:
        if _dev_mode():
            password = os.environ.get("PGPASSWORD", "")
        if not password:
            raise ValueError(
                "PGPASSWORD not configured — set ECHO_COMPLIANCE_AUDITOR_PG_PASSWORD / "
                "PGPASSWORD env or vault echo-compliance-auditor:PGPASSWORD"
            )
    host = os.environ.get("PGHOST") or ("localhost" if _dev_mode() else None)
    user = os.environ.get("PGUSER") or ("echo" if _dev_mode() else None)
    dbname = os.environ.get("PGDATABASE") or ("echo" if _dev_mode() else None)
    if not host or not user or not dbname:
        raise ValueError("Missing required DB config: PGHOST, PGUSER, PGDATABASE")
    port = int(os.environ.get("PGPORT", "5432"))
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "dbname": dbname,
        "connect_timeout": 5,  # harden: network/DB timeout=5
        "application_name": "echo-compliance-auditor",
    }


def _client_is_loopback(request: Request | None) -> bool:
    if request is None:
        return False
    host = (request.client.host if request.client else "") or ""
    return host in _LOOPBACK_HOSTS


def extract_api_key(request: Request | None, header_key: str | None = None) -> str | None:
    """API key from X-Echo-API-Key or Authorization Bearer only.

    Query-string ``?key=`` is intentionally rejected: credentials in URLs are
    captured by access logs, browser history, and reverse-proxy traces.
    """
    if header_key:
        return header_key.strip() or None
    if request is None:
        return None
    hdr = request.headers.get("X-Echo-API-Key") or request.headers.get("x-echo-api-key")
    if hdr:
        return hdr.strip() or None
    auth = request.headers.get("Authorization") or request.headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        return auth[7:].strip() or None
    # Do not read request.query_params.get("key") — secret-in-URL is banned.
    return None


def _check_auth(
    endpoint: str,
    x_echo_api_key: str | None,
    *,
    request: Request | None = None,
) -> AuthContext:
    """Core authz check for an endpoint tier."""
    tier = ENDPOINT_AUTH.get(endpoint, AUTH_WRITE)
    ctx: AuthContext = {
        "authenticated": False,
        "tier": tier,
        "principal": "anonymous",
        "endpoint": endpoint,
    }

    if tier == AUTH_PUBLIC:
        ctx["authenticated"] = True
        return ctx

    expected = api_key()
    if not expected:
        logger.error("auth misconfigured: API key not set for endpoint=%s", endpoint)
        raise HTTPException(status_code=503, detail="service auth not configured")

    presented = extract_api_key(request, x_echo_api_key)
    if not presented:
        raise HTTPException(status_code=401, detail="unauthorized")

    if len(presented) > 2048:
        raise HTTPException(status_code=401, detail="invalid api key")

    if not secure_compare(presented, expected):
        logger.warning(
            "auth_failure endpoint=%s reason=key_mismatch key_hash=%s",
            endpoint,
            hashlib.sha256(presented.encode()).hexdigest()[:16],
        )
        raise HTTPException(status_code=401, detail="unauthorized")

    ctx["authenticated"] = True
    ctx["principal"] = "api_key"
    return ctx


def require_auth(
    endpoint: str,
    request: Request | None = None,
    x_echo_api_key: str | None = None,
) -> AuthContext:
    """Programmatic authz gate used by route handlers."""
    return _check_auth(endpoint, x_echo_api_key, request=request)


def auth_dependency(
    endpoint: str,
) -> Callable[[Request, str | None, str | None], AuthContext]:
    """FastAPI dependency factory: enforce tiered authz per endpoint."""

    def _dependency(
        request: Request,
        x_echo_api_key: str | None = Header(default=None, alias="X-Echo-API-Key"),
        authorization: str | None = Header(default=None),
    ) -> AuthContext:
        token = x_echo_api_key
        if not token and authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        return _check_auth(endpoint, token, request=request)

    return _dependency


def resolve_endpoint(method: str, path: str) -> str | None:
    """Map HTTP method+path to ENDPOINT_AUTH key."""
    method = (method or "GET").upper()
    path = (path or "/").rstrip("/") or "/"
    for pattern, endpoint, methods in _PATH_ENDPOINT_MAP:
        if method in methods and pattern.match(path):
            return endpoint
    return None


def path_auth_dependency() -> Callable[[Request, str | None, str | None], AuthContext | None]:
    """Global FastAPI dependency: enforce authz by path when mapped."""

    def _dependency(
        request: Request,
        x_echo_api_key: str | None = Header(default=None, alias="X-Echo-API-Key"),
        authorization: str | None = Header(default=None),
    ) -> AuthContext | None:
        endpoint = resolve_endpoint(request.method, request.url.path)
        if endpoint is None:
            return None
        token = x_echo_api_key
        if not token and authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        return _check_auth(endpoint, token, request=request)

    return _dependency


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach standard security headers to every response."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        for k, v in SECURITY_RESPONSE_HEADERS.items():
            response.headers.setdefault(k, v)
        return response


# --- Input validation / escaping -------------------------------------------------


def validate_id(value: str, field: str = "id") -> str:
    value = (value or "").strip()
    if not value or len(value) > 128 or not ID_RE.match(value):
        raise ValueError(f"invalid {field}")
    return value


def validate_optional_id(value: str | None, field: str = "id") -> str | None:
    if value is None or value == "":
        return None
    return validate_id(value, field)


def validate_name(name: str, field: str = "name", max_len: int = 200) -> str:
    name = (name or "").strip()
    if not name or len(name) > max_len:
        raise ValueError(f"invalid {field}")
    if any(ord(c) < 32 for c in name):
        raise ValueError(f"invalid {field}")
    if re.search(r"[;<>`\\]", name):
        raise ValueError(f"invalid {field}")
    return name


def validate_text(
    text: str | None,
    field: str = "text",
    max_len: int = 4000,
    required: bool = False,
) -> str | None:
    if text is None or text == "":
        if required:
            raise ValueError(f"{field} required")
        return None
    text = text.strip()
    if not text:
        if required:
            raise ValueError(f"{field} required")
        return None
    if len(text) > max_len:
        raise ValueError(f"{field} too long")
    if any(ord(c) < 9 or ord(c) in (11, 12) for c in text if ord(c) < 32):
        raise ValueError(f"{field} contains control characters")
    # Reject embedded nulls and raw HTML/script injection markers in free-text
    if "\x00" in text:
        raise ValueError(f"{field} contains null byte")
    if re.search(r"(?i)<\s*script\b|javascript\s*:|on\w+\s*=", text):
        raise ValueError(f"{field} contains disallowed markup")
    return text


def sanitize_external(value: str | None, *, max_len: int = 4000, field: str = "value") -> str | None:
    """Validate free-text external input then HTML-escape for safe re-display.

    Use when a value may later be rendered into HTML (reports, dashboards).
    JSON API consumers receive the escaped form — still valid UTF-8 text.
    """
    cleaned = validate_text(value, field=field, max_len=max_len, required=False)
    if cleaned is None:
        return None
    return escape_html(cleaned, max_len=max_len)


def validate_severity(severity: str) -> str:
    severity = (severity or "").strip().lower()
    if severity not in SEVERITY_WHITELIST:
        raise ValueError("invalid severity")
    return severity


def validate_category(category: str) -> str:
    category = (category or "").strip().lower()
    if category not in CATEGORY_WHITELIST:
        raise ValueError("invalid category")
    return category


def validate_check_type(check_type: str) -> str:
    check_type = (check_type or "").strip().lower()
    if check_type not in CHECK_TYPE_WHITELIST:
        raise ValueError("invalid check_type")
    return check_type


def validate_finding_status(status: str) -> str:
    status = (status or "").strip().lower()
    if status not in FINDING_STATUS_WHITELIST:
        raise ValueError("invalid status")
    return status


def validate_service_name(name: str | None, *, required: bool = False) -> str | None:
    if name is None or name == "":
        if required:
            raise ValueError("service_name required")
        return None
    name = name.strip()
    if not SERVICE_NAME_RE.match(name):
        raise ValueError("invalid service_name")
    return name


def validate_service_list(services: str | None) -> list[str] | None:
    """Parse comma-separated service names into a validated list."""
    if services is None or services.strip() == "":
        return None
    out: list[str] = []
    for part in services.split(","):
        part = part.strip()
        if not part:
            continue
        svc = validate_service_name(part, required=True)
        assert svc is not None
        out.append(svc)
    if not out:
        return None
    if len(out) > 64:
        raise ValueError("too many services")
    return out


def validate_limit(limit: int, default: int = 50, max_limit: int = 200) -> int:
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = default
    return max(1, min(limit, max_limit))


def validate_enabled_flag(enabled: int | None) -> int | None:
    if enabled is None:
        return None
    try:
        v = int(enabled)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid enabled flag") from exc
    if v not in (0, 1):
        raise ValueError("enabled must be 0 or 1")
    return v


def validate_check_config_json(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("check_config required")
    if len(raw) > 16_384:
        raise ValueError("check_config too large")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("check_config must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise ValueError("check_config must be a JSON object")
    return raw


def validate_iso_datetime(value: str | None, field: str = "expires_at") -> datetime | None:
    if value is None or value == "":
        return None
    value = value.strip()
    try:
        # Support trailing Z
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"invalid {field}") from exc


def http_validation_error(exc: ValueError) -> HTTPException:
    return HTTPException(status_code=400, detail={"ok": False, "error": str(exc)})


def scan_for_hardcoded_secrets(source: str) -> list[str]:
    """Static scan helper for tests — detect obvious secret literals in source."""
    findings: list[str] = []
    patterns = [
        (r'password\s*=\s*["\']echo["\']', "hardcoded PG password"),
        (r'password\s*:\s*["\']echo["\']', "hardcoded PG password"),
        (r'get\(["\']PGPASSWORD["\']\s*,\s*["\']echo["\']\)', "hardcoded PG password default"),
        (r"PGPASSWORD\s*=\s*echo\b", "hardcoded cluster DB password in unit/env template"),
        (r"sk_live_[a-zA-Z0-9]{20,}", "stripe live key"),
        (r'api_key\s*=\s*["\'][a-zA-Z0-9_\-]{16,}["\']', "hardcoded api key literal"),
        (r'ECHO_API_KEY\s*=\s*["\'][a-zA-Z0-9_\-]{16,}["\']', "hardcoded ECHO_API_KEY literal"),
    ]
    for pattern, label in patterns:
        if re.search(pattern, source):
            findings.append(label)
    return findings


def scan_for_unsafe_sql(source: str) -> list[str]:
    """Detect non-parameterized SQL construction patterns in app source."""
    findings: list[str] = []
    if re.search(r'execute\s*\(\s*f["\']', source):
        findings.append("f-string SQL execute")
    if re.search(r'execute\s*\(\s*(?:[ruRU]?["\'](?:[^"\'\\]|\\.)*["\'])\s*\+', source):
        findings.append("string-concat SQL")
    if re.search(r'execute\s*\(\s*[ruRU]?["\'].*?["\']\s*%\s*\(', source, re.DOTALL):
        findings.append("percent-format SQL")
    if re.search(r'execute\s*\(\s*[ruRU]?["\'].*?["\']\s*\.format\s*\(', source, re.DOTALL):
        findings.append("str.format SQL")
    # Dynamic f-string WHERE enabled= without %s
    if re.search(r'f["\'][^"\']*WHERE\s+enabled=\{', source, re.IGNORECASE):
        findings.append("f-string enabled filter")
    return findings


def security_status() -> SecurityStatus:
    """Admin-facing security posture snapshot (no secret values)."""
    return {
        "ok": True,
        "service": "echo-compliance-auditor",
        "version": SERVICE_VERSION,
        "authz_endpoints": len(ENDPOINT_AUTH),
        "tiers": sorted({t for t in ENDPOINT_AUTH.values()}),
        "trust_loopback": trust_loopback(),
        "dev_mode": _dev_mode(),
        "api_key_configured": bool(api_key()),
        "pg_password_configured": bool(pg_password()),
        "vault_service": VAULT_SERVICE,
        "controls": [
            "parameterized_sql",
            "vault_or_env_secrets",
            "tiered_authz",
            "input_validation",
            "html_escape",
            "no_query_string_api_key",
            "security_headers",
            "secure_compare",
            "secret_scan",
            "timeouts",
            "retries",
            "backoff",
        ],
    }

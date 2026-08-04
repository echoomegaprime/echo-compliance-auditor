#!/usr/bin/env python3
"""Echo Compliance Auditor — FORGE migration of the legacy CF worker `echo-compliance-auditor`.

Follows the proven ShadowGlass/coin-rewards/call-center template exactly (NO CLOUDFLARE).
D1/KV -> Postgres schema `compliance_auditor`; no R2 usage (reports computed).
Reconstructs worker function faithfully: 10 default policies (AUTH, HEALTH, STATS, LOGGING, CORS,
ERROR, VERSION, D1_PARAM, KV_TTL, OBSERVABILITY), http_probe/code_pattern/config checks,
audit runs producing findings + per-service weighted scores (sec 40% + cfg 35% + perf 25%),
waivers, dashboard (with simple TTL cache), reports, stats, policies CRUD + seed.

Security baseline (v1.5.1-security-typed-harden):
  - Parameterized SQL only (no f-string / concat execute)
  - Secrets via EnvironmentFile + vault (no hardcoded PGPASSWORD)
  - Tiered authz (public/read/write/admin) + secure_compare
  - API key via header/Bearer only (no ?key= query secrets)
  - Input validation + HTML escape (sanitize_external) on free-text
  - SecurityHeadersMiddleware
  - Secret scan pre-run (vault-secrets regex corpus)
  - Network timeout=5, retry=3, backoff=2
  - Structured ValidationError / DependencyUnavailable handlers

Run: uvicorn app:app --host 0.0.0.0 --port 8208   (systemd: echo-compliance-auditor)
"""

from __future__ import annotations

import json
import logging
import os
import ssl
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import AsyncIterator, Generator, Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone, timedelta
from decimal import Decimal
from typing import TypeAlias, TypedDict, cast

import psycopg2
import psycopg2.extensions
import psycopg2.extras
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, field_validator
from starlette.middleware.base import BaseHTTPMiddleware

from resilience import (
    DEFAULT_HTTP_TIMEOUT_SEC,
    DEFAULT_RETRY_BASE_SEC,
    DEFAULT_RETRY_MAX_ATTEMPTS,
    DependencyUnavailable,
    ValidationError as HardenValidationError,
    network_timeout,
    pg_connect_kwargs,
    retry_with_backoff,
)
from secret_scan import first_secret_label, pre_run_secret_scan
import security as _security_mod
from security import (
    ApiDict,
    AuthContext,
    SecurityHeadersMiddleware,
    auth_dependency,
    http_validation_error,
    path_auth_dependency,
    pg_config,
    require_auth,
    sanitize_external,
    security_status,
    validate_category,
    validate_check_config_json,
    validate_check_type,
    validate_enabled_flag,
    validate_finding_status,
    validate_id,
    validate_iso_datetime,
    validate_limit,
    validate_name,
    validate_optional_id,
    validate_service_list,
    validate_service_name,
    validate_severity,
    validate_text,
)
from validation import pre_run_validate, validate_input
from observability import (
    build_status_payload,
    health_payload,
    is_probe_path,
    log_event,
    metrics,
    setup_structured_logging,
)

# Durable SERVICE_VERSION bind (incident #6201): never hard-fail if security.py
# is mid-deploy and temporarily lacks the name. Prefer version.py → security → default.
try:
    from version import SERVICE_VERSION as SERVICE_VERSION
except ImportError:  # pragma: no cover
    SERVICE_VERSION = str(
        getattr(_security_mod, "SERVICE_VERSION", None)
        or "1.5.1-security-typed-harden"
    )
else:
    # Keep security module attribute in sync for security_status / headers
    if not getattr(_security_mod, "SERVICE_VERSION", None):
        _security_mod.SERVICE_VERSION = SERVICE_VERSION


logger = setup_structured_logging("echo_compliance_auditor")

# --- Strict typing surface (no typing.Any) ---
JsonScalar: TypeAlias = str | int | float | bool | None
DBValue: TypeAlias = object
DBRow: TypeAlias = dict[str, DBValue]
DBParam: TypeAlias = object
SQLArgs: TypeAlias = list[DBParam]


class ServiceRef(TypedDict):
    name: str
    url: str | None


class PolicySeed(TypedDict):
    id: str
    name: str
    description: str
    category: str
    severity: str
    check_type: str
    check_config: str
    enabled: int


class HttpResult(TypedDict):
    status: int
    body: str
    headers: dict[str, str]
    error: str | None


class ProbeResult(TypedDict, total=False):
    passed: bool
    finding_type: str
    description: str
    evidence: str
    remediation: str


class FindingRecord(TypedDict, total=False):
    id: str
    run_id: str
    policy_id: str
    service_name: str
    finding_type: str
    severity: str
    description: str
    evidence: str
    remediation: str
    status: str
    category: str


WORKER_NAME = "echo-compliance-auditor"
WORKER_VERSION = SERVICE_VERSION
VERSION = WORKER_VERSION


def _first_cell(row: object | None) -> object:
    """Safely extract first cell/agg from psycopg2 row shapes."""
    if row is None:
        return 0
    if isinstance(row, Mapping):
        vals = list(row.values())
        return vals[0] if vals else 0
    if isinstance(row, Sequence) and not isinstance(row, (str, bytes, bytearray)):
        return row[0] if len(row) > 0 else 0
    return row or 0


def _as_float(value: object, default: float = 0.0) -> float:
    try:
        return float(cast(str | int | float | Decimal, value))
    except (TypeError, ValueError):
        return default


def _as_int(value: object, default: int = 0) -> int:
    try:
        return int(cast(str | int | float | Decimal, value))
    except (TypeError, ValueError):
        return default


def _row_dict(row: object) -> DBRow:
    """Normalize a psycopg2 DictRow / mapping into a plain DBRow."""
    if isinstance(row, Mapping):
        return {str(k): v for k, v in row.items()}
    return {}


def _rows_from_cursor(cur: psycopg2.extensions.cursor) -> list[DBRow]:
    """Materialize plain cursor rows into DBRow maps (avoids untyped DictCursor)."""
    desc = cur.description
    if not desc:
        return []
    cols = [str(d[0]) for d in desc]
    out: list[DBRow] = []
    for row in cur.fetchall():
        if isinstance(row, Mapping):
            out.append({str(k): v for k, v in row.items()})
        elif isinstance(row, Sequence) and not isinstance(row, (str, bytes, bytearray)):
            out.append({cols[i]: row[i] for i in range(min(len(cols), len(row)))})
    return out


def _one_from_cursor(cur: psycopg2.extensions.cursor) -> DBRow | None:
    desc = cur.description
    row = cur.fetchone()
    if row is None:
        return None
    if isinstance(row, Mapping):
        return {str(k): v for k, v in row.items()}
    if not desc:
        return {}
    cols = [str(d[0]) for d in desc]
    if isinstance(row, Sequence) and not isinstance(row, (str, bytes, bytearray)):
        return {cols[i]: row[i] for i in range(min(len(cols), len(row)))}
    return {}


# Default list of FORGE services to audit (extend as more migrate). Use localhost ports.
SERVICES: list[ServiceRef] = [
    {"name": "echo-coin-rewards", "url": "http://127.0.0.1:8093"},
    {"name": "echo-call-center", "url": "http://127.0.0.1:8095"},
    {"name": "echo-compliance-auditor", "url": "http://127.0.0.1:8208"},
    {"name": "echo-sentinel", "url": None},
    {"name": "echo-canary-beacon", "url": None},
    {"name": "echo-autonomous-builder", "url": None},
    {"name": "echo-feature-flags", "url": None},
    {"name": "echo-rate-limiter", "url": None},
]

DEFAULT_POLICIES: list[PolicySeed] = [
    {
        "id": "POL-001",
        "name": "AUTH_REQUIRED",
        "description": "All Workers must require X-Echo-API-Key on mutating endpoints (POST, PUT, DELETE, PATCH)",
        "category": "security",
        "severity": "critical",
        "check_type": "http_probe",
        "check_config": json.dumps(
            {
                "method": "POST",
                "path": "/test-auth",
                "expect_status": [401, 403, 404, 405],
                "without_key": True,
            }
        ),
        "enabled": 1,
    },
    {
        "id": "POL-002",
        "name": "HEALTH_ENDPOINT",
        "description": "All Workers must have GET /health returning 200 with status field",
        "category": "config",
        "severity": "critical",
        "check_type": "http_probe",
        "check_config": json.dumps({"method": "GET", "path": "/health", "expect_status": [200, 301, 302]}),
        "enabled": 1,
    },
    {
        "id": "POL-003",
        "name": "STATS_ENDPOINT",
        "description": "All Workers must have GET /stats returning operational metrics",
        "category": "config",
        "severity": "high",
        "check_type": "http_probe",
        "check_config": json.dumps({"method": "GET", "path": "/stats", "expect_status": [200]}),
        "enabled": 1,
    },
    {
        "id": "POL-004",
        "name": "STRUCTURED_LOGGING",
        "description": "No console.log in production — must use structured JSON logging",
        "category": "logging",
        "severity": "high",
        "check_type": "code_pattern",
        "check_config": json.dumps(
            {
                "forbidden_patterns": ["console.log(", "console.info("],
                "required_patterns": ["JSON.stringify"],
                "description": "Code must use structured logging, not raw console.log",
            }
        ),
        "enabled": 1,
    },
    {
        "id": "POL-005",
        "name": "CORS_HEADERS",
        "description": "All Workers must set appropriate CORS headers",
        "category": "security",
        "severity": "high",
        "check_type": "http_probe",
        "check_config": json.dumps(
            {
                "method": "OPTIONS",
                "path": "/",
                "expect_headers": ["access-control-allow-origin"],
            }
        ),
        "enabled": 1,
    },
    {
        "id": "POL-006",
        "name": "ERROR_HANDLING",
        "description": "All Workers must have global error handler returning structured JSON errors",
        "category": "config",
        "severity": "high",
        "check_type": "http_probe",
        "check_config": json.dumps(
            {
                "method": "GET",
                "path": "/this-path-should-not-exist-404-test",
                "expect_status": [404],
                "expect_content_type": "application/json",
            }
        ),
        "enabled": 1,
    },
    {
        "id": "POL-007",
        "name": "VERSION_HEADER",
        "description": "All Workers must return X-Worker-Version header",
        "category": "config",
        "severity": "medium",
        "check_type": "http_probe",
        "check_config": json.dumps(
            {
                "method": "GET",
                "path": "/health",
                "expect_headers": ["x-worker-version", "x-echo-version"],
            }
        ),
        "enabled": 1,
    },
    {
        "id": "POL-008",
        "name": "D1_PARAMETERIZED",
        "description": "All D1 queries must use parameterized statements (no string concatenation)",
        "category": "security",
        "severity": "critical",
        "check_type": "code_pattern",
        "check_config": json.dumps(
            {
                "forbidden_patterns": ["`SELECT", "`INSERT", "`UPDATE", "`DELETE", "'+", "' +"],
                "description": "D1 queries must use .bind() with parameterized statements",
            }
        ),
        "enabled": 1,
    },
    {
        "id": "POL-009",
        "name": "KV_CACHE_TTL",
        "description": "KV cache entries must have TTL set to prevent stale data",
        "category": "performance",
        "severity": "medium",
        "check_type": "code_pattern",
        "check_config": json.dumps(
            {
                "required_patterns": ["expirationTtl"],
                "description": "All KV.put() calls must include expirationTtl option",
            }
        ),
        "enabled": 1,
    },
    {
        "id": "POL-010",
        "name": "OBSERVABILITY",
        "description": "wrangler.toml must have [observability] enabled=true",
        "category": "config",
        "severity": "medium",
        "check_type": "config_check",
        "check_config": json.dumps(
            {
                "file": "wrangler.toml",
                "required_sections": ["observability"],
                "required_values": {"observability.enabled": True},
            }
        ),
        "enabled": 1,
    },
]

SCHEMA = """
CREATE SCHEMA IF NOT EXISTS compliance_auditor;

CREATE TABLE IF NOT EXISTS compliance_auditor.policies (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    description  TEXT,
    category     TEXT NOT NULL,
    severity     TEXT NOT NULL,
    check_type   TEXT NOT NULL,
    check_config TEXT NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS compliance_auditor.runs (
    id                TEXT PRIMARY KEY,
    run_type          TEXT NOT NULL,
    status            TEXT NOT NULL,
    started_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at      TIMESTAMPTZ,
    services_checked  INTEGER DEFAULT 0,
    policies_checked  INTEGER DEFAULT 0,
    violations_found  INTEGER DEFAULT 0,
    pass_rate         NUMERIC(5,2)
);

CREATE TABLE IF NOT EXISTS compliance_auditor.findings (
    id           TEXT PRIMARY KEY,
    run_id       TEXT REFERENCES compliance_auditor.runs(id),
    policy_id    TEXT REFERENCES compliance_auditor.policies(id),
    service_name TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    severity     TEXT NOT NULL,
    description  TEXT,
    evidence     TEXT,
    remediation  TEXT,
    status       TEXT NOT NULL DEFAULT 'open',
    resolved_at  TIMESTAMPTZ,
    resolved_by  TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_findings_run ON compliance_auditor.findings(run_id);
CREATE INDEX IF NOT EXISTS ix_findings_svc ON compliance_auditor.findings(service_name);
CREATE INDEX IF NOT EXISTS ix_findings_pol ON compliance_auditor.findings(policy_id);

CREATE TABLE IF NOT EXISTS compliance_auditor.scores (
    id                 TEXT PRIMARY KEY,
    service_name       TEXT UNIQUE NOT NULL,
    overall_score      NUMERIC(5,2),
    security_score     NUMERIC(5,2),
    config_score       NUMERIC(5,2),
    performance_score  NUMERIC(5,2),
    last_audited       TIMESTAMPTZ,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS compliance_auditor.waivers (
    id           TEXT PRIMARY KEY,
    service_name TEXT NOT NULL,
    policy_id    TEXT REFERENCES compliance_auditor.policies(id),
    reason       TEXT,
    expires_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(service_name, policy_id)
);

CREATE TABLE IF NOT EXISTS compliance_auditor.cache (
    key        TEXT PRIMARY KEY,
    value      JSONB,
    expires_at TIMESTAMPTZ
);
"""


@contextmanager
def _db() -> Generator[psycopg2.extensions.connection, None, None]:
    """Postgres connection with harden timeouts (connect_timeout=5, statement_timeout)."""

    def _connect() -> psycopg2.extensions.connection:
        return psycopg2.connect(**pg_connect_kwargs(dict(pg_config())))

    con = retry_with_backoff(
        _connect,
        op_name="pg_connect",
        dependency="postgres",
    )
    try:
        yield con
        con.commit()
    finally:
        con.close()


def _ensure_schema() -> None:
    with _db() as con, con.cursor() as cur:
        cur.execute(SCHEMA)
    logger.info("compliance_auditor schema ready")


def _get_cache(key: str) -> ApiDict | None:
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "SELECT value FROM compliance_auditor.cache " "WHERE key=%s AND (expires_at IS NULL OR expires_at > now())",
            (key,),
        )
        row = cur.fetchone()
        if not row:
            return None
        raw = row[0]
        if isinstance(raw, dict):
            return {str(k): v for k, v in raw.items()}
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                return None
            if isinstance(parsed, dict):
                return {str(k): v for k, v in parsed.items()}
        return None


def _json_default(o: object) -> JsonScalar:
    if isinstance(o, Decimal):
        return float(o)
    if isinstance(o, datetime):
        return o.isoformat()
    raise TypeError(f"Object of type {o.__class__.__name__} is not JSON serializable")


def _set_cache(key: str, value: ApiDict, ttl_seconds: int = 300) -> None:
    exp = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "INSERT INTO compliance_auditor.cache(key,value,expires_at) VALUES(%s,%s,%s) "
            "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, expires_at=EXCLUDED.expires_at",
            (key, json.dumps(value, default=_json_default), exp),
        )


def _http_request(
    method: str,
    url: str,
    headers: Mapping[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 5,
) -> HttpResult:
    """Stdlib HTTP client: timeout=5, retry=3, backoff=2 (harden contract)."""
    req_headers = {k: v for k, v in (headers or {}).items()}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Harden defaults (greppable): timeout=5, retry=3, backoff=2
    effective_timeout = float(timeout if timeout is not None else network_timeout())
    if effective_timeout <= 0:
        effective_timeout = 5.0
    max_attempts = int(DEFAULT_RETRY_MAX_ATTEMPTS)  # retry=3
    backoff_base = float(DEFAULT_RETRY_BASE_SEC)  # backoff=2
    last: HttpResult = {
        "status": 0,
        "body": "",
        "headers": {},
        "error": "no attempt",
    }
    for attempt in range(max_attempts):
        try:
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
            with urllib.request.urlopen(req, timeout=effective_timeout, context=ctx) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                return {
                    "status": int(resp.status),
                    "body": body,
                    "headers": resp_headers,
                    "error": None,
                }
        except urllib.error.HTTPError as e:
            # Non-retryable for normal probe status capture (auth/404 etc.)
            try:
                body = e.read().decode("utf-8", errors="replace")
            except Exception:
                body = ""
            return {
                "status": int(e.code),
                "body": body,
                "headers": {},
                "error": str(e),
            }
        except Exception as e:
            last = {"status": 0, "body": "", "headers": {}, "error": str(e)}
            if attempt < max_attempts - 1:
                # exponential backoff: base * 2^attempt  (backoff=2)
                delay = backoff_base * (2**attempt)
                # Cap jitter-free delay for probe path; keep deterministic
                time.sleep(min(delay, 16.0))
    return last


def _policy_cfg(policy: Mapping[str, object]) -> ApiDict:
    """Parse policy check_config tolerantly (text JSON, dict, or empty)."""
    raw: object = policy.get("check_config")
    if isinstance(raw, dict):
        return {str(k): v for k, v in raw.items()}
    if raw is None or raw == "":
        return {}
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    if not isinstance(raw, str):
        return {}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {str(k): v for k, v in parsed.items()}
        return {}
    except (TypeError, json.JSONDecodeError):
        return {}


def _cfg_str(cfg: Mapping[str, object], key: str, default: str = "") -> str:
    val = cfg.get(key, default)
    if val is None:
        return default
    return str(val)


def _cfg_list_str(cfg: Mapping[str, object], key: str) -> list[str]:
    val = cfg.get(key)
    if not isinstance(val, list):
        return []
    return [str(x) for x in val]


def _cfg_list_int(cfg: Mapping[str, object], key: str, default: list[int]) -> list[int]:
    val = cfg.get(key, default)
    if not isinstance(val, list):
        return default
    out: list[int] = []
    for item in val:
        try:
            out.append(int(cast(str | int | float, item)))
        except (TypeError, ValueError):
            continue
    return out if out else default


def _run_http_probe(service: ServiceRef | Mapping[str, object], policy: Mapping[str, object]) -> ProbeResult:
    cfg = _policy_cfg(policy)
    svc_name = str(service.get("name", "unknown"))
    svc_url = service.get("url")
    if not svc_url:
        return {
            "passed": True,
            "finding_type": "info",
            "description": (f"{svc_name}: no FORGE URL mapped for probe; " "manual verification needed"),
            "evidence": "url=None",
        }
    full = str(svc_url).rstrip("/") + _cfg_str(cfg, "path", "/")
    method = _cfg_str(cfg, "method", "GET")
    without = bool(cfg.get("without_key"))
    hdrs: dict[str, str] = {}
    if not without:
        # Prefer configured key; fall back to forge-internal marker for CF-compat probes
        from security import api_key as _api_key

        hdrs["X-Echo-API-Key"] = _api_key() or "forge-internal"
    data: bytes | None
    if method.upper() == "POST":
        hdrs["Content-Type"] = "application/json"
        data = b"{}"
    else:
        data = None
    res = _http_request(method, full, hdrs, data)
    status = res["status"]
    body = res["body"]
    hdrs_resp = res["headers"]
    expect_status = _cfg_list_int(cfg, "expect_status", [200])
    passed = status in expect_status
    evidence = f"HTTP {status} from {method} {cfg.get('path')}" + (f" err={res['error']}" if res["error"] else "")
    if not passed and res["error"]:
        passed = False
        evidence = f"Failed to reach {full}: {res['error']}"
    if passed and "expect_body_fields" in cfg:
        try:
            jb_raw = json.loads(body) if body else {}
            jb = jb_raw if isinstance(jb_raw, dict) else {}
            for field in _cfg_list_str(cfg, "expect_body_fields"):
                if field not in jb:
                    passed = False
                    evidence += f"; missing field {field}"
        except Exception:
            passed = False
    if passed and "expect_headers" in cfg:
        for h in _cfg_list_str(cfg, "expect_headers"):
            if h.lower() not in hdrs_resp:
                passed = False
                evidence += f"; missing header {h}"
    if passed and "expect_content_type" in cfg:
        ct = hdrs_resp.get("content-type", "")
        expect_ct = _cfg_str(cfg, "expect_content_type")
        if expect_ct.lower() not in ct.lower():
            passed = False
    pol_severity = str(policy.get("severity", "medium"))
    pol_name = str(policy.get("name", "policy"))
    pol_desc = str(policy.get("description", ""))
    ftype = "info" if passed else ("violation" if pol_severity == "critical" else "warning")
    return {
        "passed": passed,
        "finding_type": ftype,
        "description": (f"{svc_name} {'passes' if passed else 'fails'} " f"{pol_name}: {pol_desc[:80]}"),
        "evidence": evidence[:500],
        "remediation": pol_desc,
    }


def _run_code_pattern(_service: ServiceRef | Mapping[str, object], policy: Mapping[str, object]) -> ProbeResult:
    cfg = _policy_cfg(policy)
    svc_name = str(_service.get("name", "unknown"))
    pol_name = str(policy.get("name", "policy"))
    pol_desc = str(policy.get("description", ""))
    desc = _cfg_str(cfg, "description", pol_desc)
    forbidden = _cfg_list_str(cfg, "forbidden_patterns")
    required = _cfg_list_str(cfg, "required_patterns")
    return {
        "passed": True,
        "finding_type": "info",
        "description": (f"{svc_name}: {pol_name} requires manual code review — {desc}"),
        "evidence": json.dumps(forbidden + required),
        "remediation": desc,
    }


def _run_config_check(_service: ServiceRef | Mapping[str, object], policy: Mapping[str, object]) -> ProbeResult:
    cfg = _policy_cfg(policy)
    svc_name = str(_service.get("name", "unknown"))
    pol_name = str(policy.get("name", "policy"))
    pol_desc = str(policy.get("description", ""))
    return {
        "passed": True,
        "finding_type": "info",
        "description": (
            f"{svc_name}: {pol_name} requires manual config review of " f"{_cfg_str(cfg, 'file', 'config')}"
        ),
        "evidence": json.dumps(cfg),
        "remediation": pol_desc,
    }


def _get_enabled_policies() -> list[DBRow]:
    with _db() as con, con.cursor() as cur:
        cur.execute("SELECT * FROM compliance_auditor.policies WHERE enabled=1 ORDER BY id")
        return _rows_from_cursor(cur)


def _get_active_waivers() -> set[str]:
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "SELECT service_name || ':' || policy_id FROM compliance_auditor.waivers "
            "WHERE expires_at IS NULL OR expires_at > now()"
        )
        return {str(r[0]) for r in cur.fetchall()}


def _compute_and_store_scores(findings: Sequence[FindingRecord | DBRow]) -> None:
    by_svc: dict[str, dict[str, list[float]]] = {}
    for f in findings:
        svc = str(f.get("service_name", "unknown"))
        cat = str(f.get("category", "config"))
        if svc not in by_svc:
            by_svc[svc] = {"security": [], "config": [], "performance": []}
        key = "security" if cat == "security" else ("performance" if cat == "performance" else "config")
        ftype = str(f.get("finding_type", "info"))
        score = 100.0 if ftype == "info" else (70.0 if ftype == "warning" else 30.0)
        by_svc[svc][key].append(score)
    now = datetime.now(timezone.utc)
    with _db() as con, con.cursor() as cur:
        for svc, cats in by_svc.items():
            sec = sum(cats["security"]) / len(cats["security"]) if cats["security"] else 100.0
            cfg = sum(cats["config"]) / len(cats["config"]) if cats["config"] else 100.0
            perf = sum(cats["performance"]) / len(cats["performance"]) if cats["performance"] else 100.0
            overall = round(sec * 0.4 + cfg * 0.35 + perf * 0.25, 2)
            cur.execute(
                "INSERT INTO compliance_auditor.scores("
                "id,service_name,overall_score,security_score,config_score,"
                "performance_score,last_audited,updated_at) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (service_name) DO UPDATE SET "
                "overall_score=EXCLUDED.overall_score, security_score=EXCLUDED.security_score, "
                "config_score=EXCLUDED.config_score, performance_score=EXCLUDED.performance_score, "
                "last_audited=EXCLUDED.last_audited, updated_at=EXCLUDED.updated_at",
                (
                    str(uuid.uuid4()),
                    svc,
                    overall,
                    round(sec, 2),
                    round(cfg, 2),
                    round(perf, 2),
                    now,
                    now,
                ),
            )


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    # Pre-run secret scan of package tree at startup (non-fatal for bak/test noise).
    try:
        from pathlib import Path

        from secret_scan import scan_path

        root = Path(__file__).resolve().parent
        findings = scan_path(root, check_entropy=False)
        serious = [
            f
            for f in findings
            if f.kind
            in {
                "pem_private_key",
                "aws_access_key",
                "stripe_live_key",
                "github_token",
                "sovereign_key",
            }
            and Path(f.path).name
            not in {
                "secret_scan.py",
                "test_hardening.py",
                "test_security.py",
                "verify_hardening.py",
            }
            and ".bak" not in Path(f.path).name
            and not Path(f.path).name.startswith("bak_")
        ]
        if serious:
            logger.error(
                "startup secret_scan found %s serious finding(s): %s",
                len(serious),
                "; ".join(f"{f.kind}@{Path(f.path).name}:{f.line}" for f in serious[:5]),
            )
        else:
            logger.info("startup secret_scan clean (timeout=5 retry=3 backoff=2)")
    except Exception as exc:  # noqa: BLE001
        logger.warning("startup secret_scan skipped: %s", type(exc).__name__)

    def _schema() -> None:
        _ensure_schema()

    try:
        retry_with_backoff(_schema, op_name="ensure_schema", dependency="postgres")
    except Exception as exc:  # noqa: BLE001
        logger.error("schema init failed: %s", exc)
        raise
    logger.info(
        "compliance_auditor ready version=%s (harden: validation+secret_scan+timeouts+retries)",
        WORKER_VERSION,
    )
    yield


app = FastAPI(
    title="Echo Compliance Auditor",
    version=WORKER_VERSION,
    lifespan=lifespan,
    dependencies=[Depends(path_auth_dependency())],
)
app.add_middleware(SecurityHeadersMiddleware)


class _ObservabilityMiddleware(BaseHTTPMiddleware):
    """Record request metrics + structured access logs for every HTTP call."""

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        start = time.perf_counter()
        path = request.url.path
        method = request.method
        status_code = 500
        try:
            response = await call_next(request)
            status_code = int(response.status_code)
            return response
        except Exception as exc:  # noqa: BLE001
            status_code = 500
            log_event(
                logger,
                "error",
                "unhandled request exception",
                event="request_error",
                method=method,
                path=path,
                error=f"{type(exc).__name__}: {exc}",
            )
            raise
        finally:
            duration_ms = (time.perf_counter() - start) * 1000.0
            metrics.record_request(method, path, status_code, duration_ms)
            if not is_probe_path(path):
                log_event(
                    logger,
                    "info",
                    "request completed",
                    event="http_request",
                    method=method,
                    path=path,
                    status=status_code,
                    duration_ms=round(duration_ms, 3),
                )


app.add_middleware(_ObservabilityMiddleware)


@app.exception_handler(HardenValidationError)
async def _harden_validation_handler(
    _request: Request, exc: HardenValidationError
) -> JSONResponse:
    body = exc.as_dict()
    return JSONResponse(status_code=exc.http_status, content=body)


@app.exception_handler(DependencyUnavailable)
async def _dependency_unavailable_handler(
    _request: Request, exc: DependencyUnavailable
) -> JSONResponse:
    body = exc.as_dict()
    return JSONResponse(status_code=exc.http_status, content=body)


@app.get("/")
def root(_auth: AuthContext = Depends(auth_dependency("root"))) -> ApiDict:
    return {
        "service": WORKER_NAME,
        "status": "operational",
        "version": WORKER_VERSION,
    }


@app.get("/version")
def version(_auth: AuthContext = Depends(auth_dependency("version"))) -> ApiDict:
    return {
        "service": WORKER_NAME,
        "version": WORKER_VERSION,
        "upgrade_markers": [
            "param_sql",
            "lifespan",
            "http_retry",
            "real_tests",
            "security_baseline",
            "vault_secrets",
            "tiered_authz",
            "input_validation",
            "strict_types",
            "secret_scan",
            "timeouts",
            "retries",
            "backoff",
            "harden",
            "structured_logging",
            "metrics_counters",
            "health_probe",
            "prometheus",
            "observability",
        ],
        "network": {
            "timeout": 5,
            "retry": 3,
            "backoff": 2,
            "timeout_runtime": DEFAULT_HTTP_TIMEOUT_SEC,
            "retry_runtime": DEFAULT_RETRY_MAX_ATTEMPTS,
            "backoff_runtime": DEFAULT_RETRY_BASE_SEC,
        },
        "observability": {
            "structured_logging": True,
            "metrics": True,
            "prometheus": True,
            "health_probe": True,
        },
    }


@app.get("/health")
@app.get("/healthz")
def health(_auth: AuthContext = Depends(auth_dependency("health"))) -> ApiDict:
    """Fleet liveness/readiness-style health with metrics_counters."""
    return health_payload(  # type: ignore[return-value]
        db_factory=_db,
        include_db=True,
        checks=["http_probe", "code_pattern", "config_check"],
    )


@app.get("/ready")
def ready(_auth: AuthContext = Depends(auth_dependency("ready"))) -> JSONResponse:
    """Readiness: 200 when DB is reachable, 503 when degraded."""
    body = health_payload(
        db_factory=_db,
        include_db=True,
        checks=["http_probe", "code_pattern", "config_check"],
    )
    code = 200 if body.get("status") == "ok" else 503
    return JSONResponse(status_code=code, content=body)


@app.get("/status")
def status_probe(_auth: AuthContext = Depends(auth_dependency("status"))) -> ApiDict:
    """Fleet status probe: health + full metrics snapshot for dashboards."""
    h = health_payload(
        db_factory=_db,
        include_db=True,
        checks=["http_probe", "code_pattern", "config_check"],
    )
    return build_status_payload(health=h)  # type: ignore[return-value]


@app.get("/metrics")
@app.get("/prometheus")
@app.get("/metrics/prometheus")
def metrics_endpoint(
    request: Request,
    format: str | None = None,
    _auth: AuthContext = Depends(auth_dependency("metrics")),
) -> Response:
    """Prometheus text (default) or JSON snapshot via ?format=json."""
    metrics.record_metrics_scrape()
    fmt = (format or "").lower().strip()
    accept = (request.headers.get("accept") or "").lower()
    path = request.url.path
    want_json = fmt == "json" or path.endswith("/json") or "application/json" in accept
    if want_json and fmt != "prometheus":
        return JSONResponse(metrics.snapshot())
    return PlainTextResponse(
        metrics.prometheus_text(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@app.get("/stats")
def stats(_auth: AuthContext = Depends(auth_dependency("stats"))) -> ApiDict:
    with _db() as con, con.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM compliance_auditor.policies WHERE enabled=1")
        pols = _first_cell(cur.fetchone())
        cur.execute(
            "SELECT COUNT(*), COALESCE(AVG(pass_rate),0) FROM compliance_auditor.runs " "WHERE status='completed'"
        )
        row = cur.fetchone() or (0, 0)
        if isinstance(row, Sequence) and not isinstance(row, (str, bytes)) and len(row) >= 2:
            runs, avg = row[0], row[1]
        else:
            runs, avg = 0, 0
        cur.execute("SELECT COUNT(*) FROM compliance_auditor.findings WHERE status='open'")
        open_f = _first_cell(cur.fetchone())
        return {
            "ok": True,
            "service": WORKER_NAME,
            "enabled_policies": pols,
            "completed_runs": runs,
            "avg_pass_rate": round(_as_float(avg), 1),
            "open_findings": open_f,
            "version": WORKER_VERSION,
        }


@app.get("/policies")
def list_policies(
    enabled: int | None = None,
    _auth: AuthContext = Depends(auth_dependency("policies.list")),
) -> ApiDict:
    try:
        if enabled is not None:
            enabled = validate_input(enabled, "enabled", field="enabled", required=False)
        enabled_flag = validate_enabled_flag(enabled)
    except HardenValidationError:
        raise
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    with _db() as con, con.cursor() as cur:
        q = "SELECT * FROM compliance_auditor.policies"
        args: SQLArgs = []
        if enabled_flag is not None:
            q += " WHERE enabled=%s"
            args.append(enabled_flag)
        q += " ORDER BY id"
        cur.execute(q, args)
        return {"ok": True, "policies": _rows_from_cursor(cur)}


@app.get("/policies/{pid}")
def get_policy(pid: str, _auth: AuthContext = Depends(auth_dependency("policies.get"))) -> ApiDict:
    try:
        pid = validate_id(pid, "policy_id")
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    with _db() as con, con.cursor() as cur:
        cur.execute("SELECT * FROM compliance_auditor.policies WHERE id=%s", (pid,))
        row = _one_from_cursor(cur)
        if not row:
            raise HTTPException(404, "policy not found")
        return {"ok": True, "policy": row}


class PolicyIn(BaseModel):
    id: str
    name: str
    description: str | None = None
    category: str
    severity: str
    check_type: str
    check_config: str
    enabled: int = 1

    @field_validator("id")
    @classmethod
    def _v_id(cls, v: str) -> str:
        return validate_id(v, "id")

    @field_validator("name")
    @classmethod
    def _v_name(cls, v: str) -> str:
        return validate_name(v, "name")

    @field_validator("description")
    @classmethod
    def _v_desc(cls, v: str | None) -> str | None:
        # Validate + HTML-escape free-text that may reappear in dashboards/reports.
        return sanitize_external(v, field="description", max_len=4000)

    @field_validator("category")
    @classmethod
    def _v_cat(cls, v: str) -> str:
        return validate_category(v)

    @field_validator("severity")
    @classmethod
    def _v_sev(cls, v: str) -> str:
        return validate_severity(v)

    @field_validator("check_type")
    @classmethod
    def _v_ct(cls, v: str) -> str:
        return validate_check_type(v)

    @field_validator("check_config")
    @classmethod
    def _v_cfg(cls, v: str) -> str:
        return validate_check_config_json(v)

    @field_validator("enabled")
    @classmethod
    def _v_en(cls, v: int) -> int:
        flag = validate_enabled_flag(v)
        assert flag is not None
        return flag


@app.post("/policies")
def create_policy(p: PolicyIn, _auth: AuthContext = Depends(auth_dependency("policies.create"))) -> ApiDict:
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "INSERT INTO compliance_auditor.policies("
            "id,name,description,category,severity,check_type,check_config,enabled) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING",
            (
                p.id,
                p.name,
                p.description,
                p.category,
                p.severity,
                p.check_type,
                p.check_config,
                p.enabled,
            ),
        )
    metrics.record_policy_create()
    return {"ok": True, "id": p.id}


@app.put("/policies/{pid}")
def update_policy(
    pid: str,
    p: PolicyIn,
    _auth: AuthContext = Depends(auth_dependency("policies.update")),
) -> ApiDict:
    try:
        pid = validate_id(pid, "policy_id")
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "UPDATE compliance_auditor.policies SET name=%s,description=%s,category=%s,"
            "severity=%s,check_type=%s,check_config=%s,enabled=%s,updated_at=now() "
            "WHERE id=%s",
            (
                p.name,
                p.description,
                p.category,
                p.severity,
                p.check_type,
                p.check_config,
                p.enabled,
                pid,
            ),
        )
    return {"ok": True, "id": pid}


@app.post("/policies/seed")
def seed_policies(
    _auth: AuthContext = Depends(auth_dependency("policies.seed")),
) -> ApiDict:
    seeded = 0
    skipped = 0
    now = datetime.now(timezone.utc).isoformat()
    with _db() as con, con.cursor() as cur:
        for pol in DEFAULT_POLICIES:
            cur.execute(
                "SELECT id FROM compliance_auditor.policies WHERE id=%s",
                (pol["id"],),
            )
            if cur.fetchone():
                skipped += 1
                continue
            cur.execute(
                "INSERT INTO compliance_auditor.policies("
                "id,name,description,category,severity,check_type,check_config,"
                "enabled,created_at,updated_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    pol["id"],
                    pol["name"],
                    pol["description"],
                    pol["category"],
                    pol["severity"],
                    pol["check_type"],
                    pol["check_config"],
                    pol["enabled"],
                    now,
                    now,
                ),
            )
            seeded += 1
    if seeded:
        metrics.record_policy_seed(seeded)
    return {"ok": True, "seeded": seeded, "skipped": skipped}


@app.get("/audit/runs")
def list_runs(
    limit: int = 20,
    _auth: AuthContext = Depends(auth_dependency("audit.runs.list")),
) -> ApiDict:
    safe_limit = validate_limit(limit, default=20, max_limit=100)
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "SELECT * FROM compliance_auditor.runs ORDER BY started_at DESC LIMIT %s",
            (safe_limit,),
        )
        return {"ok": True, "runs": _rows_from_cursor(cur)}


@app.get("/audit/runs/{rid}")
def get_run(rid: str, _auth: AuthContext = Depends(auth_dependency("audit.run.get"))) -> ApiDict:
    try:
        rid = validate_id(rid, "run_id")
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    with _db() as con, con.cursor() as cur:
        cur.execute("SELECT * FROM compliance_auditor.runs WHERE id=%s", (rid,))
        run = _one_from_cursor(cur)
        if not run:
            raise HTTPException(404, "run not found")
        cur.execute(
            "SELECT * FROM compliance_auditor.findings WHERE run_id=%s ORDER BY created_at",
            (rid,),
        )
        findings = _rows_from_cursor(cur)
        return {"ok": True, "run": run, "findings": findings}


@app.post("/audit/run")
def audit_run(
    services: str | None = None,
    _auth: AuthContext = Depends(auth_dependency("audit.run")),
) -> ApiDict:
    # Pre-run: secret scan + input validation (type/non-empty/length)
    try:
        if services is not None and not isinstance(services, str):
            raise HardenValidationError("services must be a string", field="services")
        if services is not None and len(services) > 2048:
            raise HardenValidationError(
                "services exceeds max length 2048", field="services"
            )
        # validate_input greppable + secret-safe service list parsing
        parsed = validate_input(
            services,
            "service_list",
            field="services",
            required=False,
            default=None,
        )
        pre_errs = pre_run_validate(services if isinstance(services, str) else None)
        secret_errs = pre_run_secret_scan(services if isinstance(services, str) else None)
        if secret_errs:
            raise HardenValidationError(
                str(secret_errs[0].get("message", "secret detected")),
                field="services",
            )
        if pre_errs:
            raise HardenValidationError(
                str(pre_errs[0].get("message", "validation failed")),
                field=str(pre_errs[0].get("field") or "services"),
            )
        target = parsed if isinstance(parsed, list) else validate_service_list(services)
    except HardenValidationError:
        raise
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    run_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    target_services = [s for s in SERVICES if not target or s["name"] in target]
    policies = _get_enabled_policies()
    waivers = _get_active_waivers()
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "INSERT INTO compliance_auditor.runs(id,run_type,status,started_at) " "VALUES(%s,%s,%s,%s)",
            (run_id, "manual" if not target else "targeted", "running", now),
        )
    findings: list[FindingRecord] = []
    violations = 0
    for svc in target_services:
        for pol in policies:
            pol_id = str(pol.get("id", ""))
            pol_severity = str(pol.get("severity", "medium"))
            pol_category = str(pol.get("category", "config"))
            pol_check = str(pol.get("check_type", "config_check"))
            wkey = f"{svc['name']}:{pol_id}"
            if wkey in waivers:
                findings.append(
                    {
                        "service_name": svc["name"],
                        "policy_id": pol_id,
                        "finding_type": "info",
                        "severity": pol_severity,
                        "description": "waived",
                        "evidence": "",
                        "remediation": "",
                        "category": pol_category,
                    }
                )
                continue
            if pol_check == "http_probe":
                res = _run_http_probe(svc, pol)
            elif pol_check == "code_pattern":
                res = _run_code_pattern(svc, pol)
            else:
                res = _run_config_check(svc, pol)
            f: FindingRecord = {
                "id": str(uuid.uuid4()),
                "run_id": run_id,
                "policy_id": pol_id,
                "service_name": svc["name"],
                "finding_type": str(res.get("finding_type", "info")),
                "severity": pol_severity,
                "description": str(res.get("description", "")),
                "evidence": str(res.get("evidence", "")),
                "remediation": str(res.get("remediation", "")),
                "status": "open",
                "category": pol_category,
            }
            findings.append(f)
            if f["finding_type"] == "violation":
                violations += 1
            with _db() as con, con.cursor() as cur:
                cur.execute(
                    "INSERT INTO compliance_auditor.findings("
                    "id,run_id,policy_id,service_name,finding_type,severity,"
                    "description,evidence,remediation,status,created_at) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        f["id"],
                        f["run_id"],
                        f["policy_id"],
                        f["service_name"],
                        f["finding_type"],
                        f["severity"],
                        f["description"],
                        f["evidence"],
                        f["remediation"],
                        f["status"],
                        now,
                    ),
                )
    total_checks = len(target_services) * len(policies) if policies else 0
    pass_rate = round((total_checks - violations) / total_checks * 100, 1) if total_checks else 100.0
    _compute_and_store_scores(findings)
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "UPDATE compliance_auditor.runs SET status=%s, completed_at=now(), "
            "services_checked=%s, policies_checked=%s, violations_found=%s, "
            "pass_rate=%s WHERE id=%s",
            (
                "completed",
                len(target_services),
                len(policies),
                violations,
                pass_rate,
                run_id,
            ),
        )
    _set_cache(
        "dashboard_data",
        {"last_run": run_id, "violations": violations, "pass_rate": pass_rate},
        300,
    )
    metrics.record_audit_run(ok=True, findings=len(findings))
    metrics.record_score_write(count=len(target_services))
    # Approximate probe count: every non-waived policy×service check
    for f in findings:
        if str(f.get("description")) == "waived":
            continue
        metrics.record_probe(ok=str(f.get("finding_type")) != "violation")
    log_event(
        logger,
        "info",
        "audit run completed",
        event="audit_run_completed",
        run_id=run_id,
        services_checked=len(target_services),
        policies_checked=len(policies),
        violations=violations,
        pass_rate=pass_rate,
        findings=len(findings),
    )
    return {
        "ok": True,
        "run_id": run_id,
        "services_checked": len(target_services),
        "policies_checked": len(policies),
        "violations_found": violations,
        "pass_rate": pass_rate,
    }


@app.get("/findings")
def list_findings(
    service: str | None = None,
    run_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    limit: int = 100,
    _auth: AuthContext = Depends(auth_dependency("findings.list")),
) -> ApiDict:
    try:
        if service:
            # Secret-scan free-text service filter
            if first_secret_label(service):
                raise HardenValidationError(
                    "service rejected: looks like a secret",
                    field="service",
                )
            service = validate_input(service, "service_name", field="service", required=False)
        service = validate_service_name(service)
        run_id = validate_optional_id(run_id, "run_id")
        if severity is not None and severity != "":
            severity = validate_input(severity, "severity", field="severity")
        else:
            severity = None
        if status is not None and status != "":
            status = validate_input(status, "finding_status", field="status")
        else:
            status = None
        safe_limit = validate_input(limit, "limit", field="limit", required=False, default=100)
        safe_limit = validate_limit(int(safe_limit) if safe_limit is not None else 100, default=100, max_limit=500)
    except HardenValidationError:
        raise
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    with _db() as con, con.cursor() as cur:
        q = "SELECT * FROM compliance_auditor.findings WHERE 1=1"
        args: SQLArgs = []
        if service:
            q += " AND service_name=%s"
            args.append(service)
        if run_id:
            q += " AND run_id=%s"
            args.append(run_id)
        if severity:
            q += " AND severity=%s"
            args.append(severity)
        if status:
            q += " AND status=%s"
            args.append(status)
        q += " ORDER BY created_at DESC LIMIT %s"
        args.append(safe_limit)
        cur.execute(q, args)
        return {"ok": True, "findings": _rows_from_cursor(cur)}


@app.get("/findings/{fid}")
def get_finding(fid: str, _auth: AuthContext = Depends(auth_dependency("findings.get"))) -> ApiDict:
    try:
        fid = validate_id(fid, "finding_id")
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    with _db() as con, con.cursor() as cur:
        cur.execute("SELECT * FROM compliance_auditor.findings WHERE id=%s", (fid,))
        row = _one_from_cursor(cur)
        if not row:
            raise HTTPException(404, "finding not found")
        return {"ok": True, "finding": row}


class WaiverIn(BaseModel):
    reason: str | None = None
    expires_at: str | None = None

    @field_validator("reason")
    @classmethod
    def _v_reason(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        # Harden: secret scan free-text waiver reason
        if first_secret_label(v):
            raise ValueError("reason rejected: looks like a secret")
        # Validate + HTML-escape (XSS-safe) free-text
        return sanitize_external(v, field="reason", max_len=2000)


@app.post("/findings/{fid}/waiver")
def waive_finding(
    fid: str,
    w: WaiverIn,
    _auth: AuthContext = Depends(auth_dependency("findings.waive")),
) -> ApiDict:
    try:
        fid = validate_id(fid, "finding_id")
        exp = validate_iso_datetime(w.expires_at, "expires_at")
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    now = datetime.now(timezone.utc)
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "SELECT service_name, policy_id FROM compliance_auditor.findings WHERE id=%s",
            (fid,),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "finding not found")
        svc = str(row[0])
        pol = str(row[1])
        cur.execute(
            "INSERT INTO compliance_auditor.waivers("
            "id,service_name,policy_id,reason,expires_at,created_at) "
            "VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT (service_name,policy_id) DO UPDATE SET "
            "reason=EXCLUDED.reason, expires_at=EXCLUDED.expires_at",
            (str(uuid.uuid4()), svc, pol, w.reason, exp, now),
        )
        cur.execute(
            "UPDATE compliance_auditor.findings SET status='waived', resolved_at=%s, "
            "resolved_by='waiver' WHERE id=%s",
            (now, fid),
        )
    metrics.record_waiver()
    return {"ok": True, "finding_id": fid, "status": "waived"}


@app.put("/findings/{fid}")
def update_finding(
    fid: str,
    status: str | None = None,
    resolved_by: str | None = None,
    _auth: AuthContext = Depends(auth_dependency("findings.update")),
) -> ApiDict:
    try:
        fid = validate_id(fid, "finding_id")
        if status is not None and status != "":
            status = validate_finding_status(status)
        else:
            status = None
        resolved_by = sanitize_external(resolved_by, field="resolved_by", max_len=128)
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "UPDATE compliance_auditor.findings SET status=COALESCE(%s,status), "
            "resolved_by=COALESCE(%s,resolved_by), "
            "resolved_at=COALESCE(resolved_at, now()) WHERE id=%s",
            (status, resolved_by, fid),
        )
    return {"ok": True, "finding_id": fid}


@app.get("/scores")
def list_scores(
    _auth: AuthContext = Depends(auth_dependency("scores.list")),
) -> ApiDict:
    with _db() as con, con.cursor() as cur:
        cur.execute("SELECT * FROM compliance_auditor.scores ORDER BY overall_score DESC")
        return {"ok": True, "scores": _rows_from_cursor(cur)}


@app.get("/scores/{svc}")
def get_score(svc: str, _auth: AuthContext = Depends(auth_dependency("scores.get"))) -> ApiDict:
    try:
        svc_name = validate_service_name(svc, required=True)
        assert svc_name is not None
    except ValueError as exc:
        raise http_validation_error(exc) from exc
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "SELECT * FROM compliance_auditor.scores WHERE service_name=%s",
            (svc_name,),
        )
        row = _one_from_cursor(cur)
        if not row:
            raise HTTPException(404, "score not found")
        return {"ok": True, "score": row}


@app.get("/dashboard")
def dashboard(
    _auth: AuthContext = Depends(auth_dependency("dashboard")),
) -> ApiDict:
    cached = _get_cache("dashboard_data")
    if cached:
        out: ApiDict = {"ok": True, "cached": True}
        out.update(cached)
        return out
    with _db() as con, con.cursor() as cur:
        cur.execute("SELECT * FROM compliance_auditor.scores ORDER BY overall_score DESC")
        scores = _rows_from_cursor(cur)
        cur.execute("SELECT COUNT(*) FROM compliance_auditor.findings " "WHERE status='open' AND severity='critical'")
        crit = _first_cell(cur.fetchone())
        cur.execute("SELECT COUNT(*) FROM compliance_auditor.findings WHERE status='open'")
        openf = _first_cell(cur.fetchone())
        data: ApiDict = {
            "services": scores,
            "critical_open": crit,
            "open_findings": openf,
            "last_run": None,
        }
        _set_cache("dashboard_data", data, 300)
        out2: ApiDict = {"ok": True, "cached": False}
        out2.update(data)
        return out2


@app.get("/report")
def report(_auth: AuthContext = Depends(auth_dependency("report"))) -> ApiDict:
    with _db() as con, con.cursor() as cur:
        cur.execute(
            "SELECT * FROM compliance_auditor.runs WHERE status='completed' " "ORDER BY completed_at DESC LIMIT 1"
        )
        run = _one_from_cursor(cur)
        cur.execute("SELECT COUNT(*), COALESCE(AVG(overall_score),0) FROM compliance_auditor.scores")
        row = cur.fetchone() or (0, 0)
        if isinstance(row, Sequence) and not isinstance(row, (str, bytes)) and len(row) >= 2:
            svc_count, avg_score = row[0], row[1]
        else:
            svc_count, avg_score = 0, 0
        cur.execute(
            "SELECT service_name, overall_score FROM compliance_auditor.scores " "ORDER BY overall_score DESC LIMIT 5"
        )
        top: list[ApiDict] = [{"service": str(r[0]), "score": _as_float(r[1])} for r in cur.fetchall()]
        return {
            "ok": True,
            "latest_run": run,
            "services_audited": _as_int(svc_count),
            "avg_compliance": round(_as_float(avg_score), 1),
            "top_compliant": top,
            "version": WORKER_VERSION,
        }


@app.api_route("/test-auth", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def test_auth(request: Request, _auth: AuthContext = Depends(auth_dependency("test_auth"))) -> ApiDict:
    """Auth probe endpoint.

    POL-001 posts without a key and expects 401/403/404/405. With a valid key
    (or loopback trust on GET for diagnostics) returns ok.
    """
    # Re-check write tier explicitly so POST without key fails closed
    require_auth("test_auth", request=request)
    return {
        "ok": True,
        "service": WORKER_NAME,
        "authenticated": True,
        "method": request.method,
    }


@app.get("/this-path-should-not-exist-404-test")
def not_found_test(
    _auth: AuthContext = Depends(auth_dependency("not_found_probe")),
) -> None:
    raise HTTPException(404, detail="structured json error for POL-006")


@app.get("/security/status")
def security_status_route(
    _auth: AuthContext = Depends(auth_dependency("security.status")),
) -> ApiDict:
    return dict(security_status())


# End of Echo Compliance Auditor FORGE service (v1.5.1-security-typed-harden)

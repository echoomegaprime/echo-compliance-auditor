#!/usr/bin/env python3
"""Production observability for echo-compliance-auditor (FORGE :8208).

Fleet-dashboard contract (stdlib only — no prometheus_client required):

  * JSON structured logs (one object per line) for journald + aggregators
  * Thread-safe HTTP + domain counters (audit runs, findings, probes, waivers)
  * /health + /healthz + /ready + /status probe payloads with metrics_counters
  * Prometheus text exposition (bare + namespaced series)

Library-first: same fleet shape as echo-roast / echo-worker-stage-output-contract.
No stubs. No unfinished markers.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Final, Optional

try:
    from version import SERVICE_VERSION as _CANONICAL_VERSION
except ImportError:  # pragma: no cover — partial deploy fallback
    _CANONICAL_VERSION = "1.5.1-security-typed-harden"

SERVICE_NAME: Final[str] = "echo-compliance-auditor"
SERVICE_VERSION: Final[str] = os.environ.get(
    "ECHO_SERVICE_VERSION",
    os.environ.get("ECHO_COMPLIANCE_AUDITOR_VERSION", str(_CANONICAL_VERSION)),
)
METRIC_PREFIX: Final[str] = "echo_compliance_auditor"
DEFAULT_PORT: Final[int] = int(os.environ.get("ECHO_COMPLIANCE_AUDITOR_PORT", "8208"))
DEFAULT_LOG_FILE: Final[str] = os.environ.get(
    "ECHO_COMPLIANCE_AUDITOR_LOG_FILE",
    "/home/forge/echo-compliance-auditor/logs/observability.log",
)

_PROCESS_START: Final[float] = time.time()
_LOG_CONFIGURED: bool = False
_LOG_LOCK = threading.Lock()

_SKIP_LOG_RECORD_KEYS: Final[frozenset[str]] = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "message",
        "taskName",
        "asctime",
    }
)

_PROBE_PATHS: Final[frozenset[str]] = frozenset(
    {
        "/health",
        "/healthz",
        "/ready",
        "/status",
        "/metrics",
        "/prometheus",
        "/metrics/prometheus",
        "/metrics/json",
    }
)


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def uptime_seconds() -> float:
    """Seconds since this module was first imported (process lifetime)."""
    return max(0.0, time.time() - _PROCESS_START)


def process_start_time() -> float:
    """Unix epoch when observability was first imported."""
    return _PROCESS_START


class JsonFormatter(logging.Formatter):
    """Emit one JSON object per log line for fleet log aggregation."""

    def format(self, record: logging.LogRecord) -> str:
        """Format a log record as a single-line JSON object."""
        ts = datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat()
        payload: dict[str, Any] = {
            "ts": ts,
            "timestamp": ts,
            "level": record.levelname.lower(),
            "service": SERVICE_NAME,
            "version": SERVICE_VERSION,
            "logger": record.name,
            "message": record.getMessage(),
            "msg": record.getMessage(),
            "host": socket.gethostname(),
            "pid": os.getpid(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        for key, value in record.__dict__.items():
            if key in _SKIP_LOG_RECORD_KEYS or key.startswith("_") or key in payload:
                continue
            try:
                json.dumps(value, default=str)
                payload[key] = value
            except (TypeError, ValueError):
                payload[key] = str(value)
        return json.dumps(payload, default=str, separators=(",", ":"))


def setup_structured_logging(
    name: str = "echo_compliance_auditor",
    log_level: str | None = None,
    *,
    log_file: str | None = None,
) -> logging.Logger:
    """Configure process logging for structured JSON on stdout (+ optional file)."""
    global _LOG_CONFIGURED
    level_name = (log_level or os.environ.get("LOG_LEVEL", "INFO")).upper()
    level_raw = getattr(logging, level_name, logging.INFO)
    level: int = int(level_raw) if isinstance(level_raw, int) else logging.INFO
    formatter = JsonFormatter()

    with _LOG_LOCK:
        root = logging.getLogger()
        if not _LOG_CONFIGURED:
            for handler in list(root.handlers):
                root.removeHandler(handler)
            stream = logging.StreamHandler()
            stream.setFormatter(formatter)
            root.addHandler(stream)
            target = log_file if log_file is not None else DEFAULT_LOG_FILE
            if target:
                try:
                    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
                    fh = logging.FileHandler(target)
                    fh.setFormatter(formatter)
                    root.addHandler(fh)
                except OSError:
                    pass
            root.setLevel(level)
            _LOG_CONFIGURED = True
        else:
            root.setLevel(level)

    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = True
    return logger


def log_event(
    logger: logging.Logger,
    level: str,
    message: str,
    **context: Any,
) -> None:
    """Log a structured event with optional context fields on the record."""
    level_raw = getattr(logging, level.upper(), logging.INFO)
    lvl: int = int(level_raw) if isinstance(level_raw, int) else logging.INFO
    record = logger.makeRecord(
        logger.name,
        lvl,
        "(observability)",
        0,
        message,
        args=(),
        exc_info=None,
    )
    for key, value in context.items():
        setattr(record, key, value)
    logger.handle(record)


def normalize_path(path: str) -> str:
    """Collapse high-cardinality path segments for metric labels."""
    raw = (path or "/").split("?", 1)[0] or "/"
    fixed = {
        "/health",
        "/healthz",
        "/ready",
        "/status",
        "/metrics",
        "/prometheus",
        "/metrics/prometheus",
        "/metrics/json",
        "/stats",
        "/version",
        "/dashboard",
        "/report",
        "/policies",
        "/policies/seed",
        "/audit/run",
        "/audit/runs",
        "/findings",
        "/scores",
        "/security/status",
        "/test-auth",
        "/this-path-should-not-exist-404-test",
        "/",
    }
    if raw in fixed:
        return raw
    parts = raw.strip("/").split("/")
    out: list[str] = []
    for part in parts:
        if not part:
            continue
        if part.isdigit() or (
            len(part) > 20 and part.replace("-", "").replace("_", "").isalnum()
        ):
            out.append("{id}")
        else:
            out.append(part)
    return ("/" + "/".join(out)) if out else "/"


def is_probe_path(path: str) -> bool:
    """True when path is a high-frequency fleet probe (skip INFO access logs)."""
    return (path or "").split("?", 1)[0] in _PROBE_PATHS


@dataclass
class MetricsCollector:
    """Thread-safe operational + domain counters for the fleet dashboard."""

    start_time: float = field(default_factory=time.time)
    requests_total: int = 0
    errors_total: int = 0
    requests_success: int = 0
    request_duration_ms_sum: float = 0.0
    request_duration_ms_count: int = 0
    requests_by_path: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    errors_by_path: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    requests_by_status: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    # Domain counters
    audit_runs_total: int = 0
    audit_runs_failed_total: int = 0
    findings_emitted_total: int = 0
    probes_total: int = 0
    probes_failed_total: int = 0
    policies_seeded_total: int = 0
    policies_created_total: int = 0
    waivers_total: int = 0
    scores_written_total: int = 0
    db_errors_total: int = 0
    health_probes_total: int = 0
    metrics_scrapes_total: int = 0
    # Business gauges (from DB)
    policies_enabled_count: int = 0
    open_findings_count: int = 0
    completed_runs_count: int = 0
    avg_pass_rate: float = 0.0
    db_ok: bool = True
    last_db_error: Optional[str] = None
    degraded: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def record_request(
        self,
        method: str,
        path: str,
        status_code: int,
        duration_ms: float = 0.0,
    ) -> None:
        """Record one HTTP request against path/method counters."""
        key = f"{(method or 'GET').upper()}:{normalize_path(path)}"
        code = int(status_code)
        with self._lock:
            self.requests_total += 1
            self.requests_by_path[key] += 1
            self.requests_by_status[str(code)] += 1
            self.request_duration_ms_sum += float(duration_ms)
            self.request_duration_ms_count += 1
            if code >= 400:
                self.errors_total += 1
                self.errors_by_path[key] += 1
            else:
                self.requests_success += 1

    def record_health_probe(self) -> None:
        """Increment health probe counter for /health, /healthz, /ready, /status."""
        with self._lock:
            self.health_probes_total += 1

    def record_metrics_scrape(self) -> None:
        with self._lock:
            self.metrics_scrapes_total += 1

    def record_audit_run(self, *, ok: bool, findings: int = 0) -> None:
        with self._lock:
            if ok:
                self.audit_runs_total += 1
                self.findings_emitted_total += max(0, int(findings))
            else:
                self.audit_runs_failed_total += 1
                self.errors_total += 1

    def record_probe(self, *, ok: bool) -> None:
        with self._lock:
            self.probes_total += 1
            if not ok:
                self.probes_failed_total += 1

    def record_policy_seed(self, count: int = 1) -> None:
        with self._lock:
            self.policies_seeded_total += max(0, int(count))

    def record_policy_create(self) -> None:
        with self._lock:
            self.policies_created_total += 1

    def record_waiver(self) -> None:
        with self._lock:
            self.waivers_total += 1

    def record_score_write(self, count: int = 1) -> None:
        with self._lock:
            self.scores_written_total += max(0, int(count))

    def record_db_error(self) -> None:
        with self._lock:
            self.db_errors_total += 1
            self.errors_total += 1

    def update_business_metrics(
        self,
        *,
        policies_enabled_count: int = 0,
        open_findings_count: int = 0,
        completed_runs_count: int = 0,
        avg_pass_rate: float = 0.0,
        db_ok: bool = True,
        last_db_error: Optional[str] = None,
        degraded: bool = False,
    ) -> None:
        with self._lock:
            self.policies_enabled_count = int(policies_enabled_count)
            self.open_findings_count = int(open_findings_count)
            self.completed_runs_count = int(completed_runs_count)
            self.avg_pass_rate = float(avg_pass_rate)
            self.db_ok = bool(db_ok)
            self.last_db_error = last_db_error
            self.degraded = bool(degraded)

    def snapshot(self) -> dict[str, Any]:
        """Thread-safe copy of all counters for JSON /metrics."""
        with self._lock:
            uptime = time.time() - self.start_time
            avg_ms = (
                self.request_duration_ms_sum / self.request_duration_ms_count
                if self.request_duration_ms_count
                else 0.0
            )
            error_rate = (
                self.errors_total / self.requests_total if self.requests_total else 0.0
            )
            by_path = dict(
                sorted(self.requests_by_path.items(), key=lambda kv: kv[1], reverse=True)[
                    :50
                ]
            )
            err_path = dict(
                sorted(self.errors_by_path.items(), key=lambda kv: kv[1], reverse=True)[
                    :50
                ]
            )
            by_status = dict(self.requests_by_status)
            return {
                "service": SERVICE_NAME,
                "version": SERVICE_VERSION,
                "uptime_seconds": round(uptime, 3),
                "requests_total": self.requests_total,
                "errors_total": self.errors_total,
                "requests_success": self.requests_success,
                "error_rate": round(error_rate, 6),
                "avg_request_duration_ms": round(avg_ms, 3),
                "requests_by_path": by_path,
                "errors_by_path": err_path,
                "requests_by_status": by_status,
                "audit_runs_total": self.audit_runs_total,
                "audit_runs_failed_total": self.audit_runs_failed_total,
                "findings_emitted_total": self.findings_emitted_total,
                "probes_total": self.probes_total,
                "probes_failed_total": self.probes_failed_total,
                "policies_seeded_total": self.policies_seeded_total,
                "policies_created_total": self.policies_created_total,
                "waivers_total": self.waivers_total,
                "scores_written_total": self.scores_written_total,
                "db_errors_total": self.db_errors_total,
                "health_probes_total": self.health_probes_total,
                "metrics_scrapes_total": self.metrics_scrapes_total,
                "policies_enabled_count": self.policies_enabled_count,
                "open_findings_count": self.open_findings_count,
                "completed_runs_count": self.completed_runs_count,
                "avg_pass_rate": self.avg_pass_rate,
                "db_ok": self.db_ok,
                "last_db_error": self.last_db_error,
                "degraded": self.degraded,
            }

    get_snapshot = snapshot

    def prometheus_text(self) -> str:
        """Prometheus text exposition (counter + gauge, no external libs)."""
        snap = self.snapshot()
        lines: list[str] = []

        def gauge(name: str, help_text: str, value: float) -> None:
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} gauge")
            lines.append(f"{name} {value:g}")

        def counter(name: str, help_text: str, value: float) -> None:
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} counter")
            lines.append(f"{name} {value:g}")

        # Bare names required by several fleet scrapers.
        counter(
            "requests_total",
            "Total HTTP requests handled by echo-compliance-auditor",
            float(snap["requests_total"]),
        )
        counter(
            "errors_total",
            "Total HTTP/application errors in echo-compliance-auditor",
            float(snap["errors_total"]),
        )

        p = METRIC_PREFIX
        gauge(f"{p}_up", "Service process is up", 1.0)
        gauge(
            f"{p}_degraded",
            "1 when operating in degraded dependency mode",
            1.0 if snap["degraded"] else 0.0,
        )
        gauge(f"{p}_uptime_seconds", "Process uptime in seconds", float(snap["uptime_seconds"]))
        counter(f"{p}_http_requests_total", "Total HTTP requests", float(snap["requests_total"]))
        counter(f"{p}_http_errors_total", "HTTP/application errors", float(snap["errors_total"]))
        counter(
            f"{p}_http_requests_success_total",
            "Successful HTTP requests",
            float(snap["requests_success"]),
        )
        gauge(f"{p}_http_error_rate", "Fraction of requests with errors", float(snap["error_rate"]))
        gauge(
            f"{p}_http_avg_duration_ms",
            "Average request duration ms",
            float(snap["avg_request_duration_ms"]),
        )
        counter(f"{p}_audit_runs_total", "Completed audit runs", float(snap["audit_runs_total"]))
        counter(
            f"{p}_audit_runs_failed_total",
            "Failed audit runs",
            float(snap["audit_runs_failed_total"]),
        )
        counter(
            f"{p}_findings_emitted_total",
            "Findings written by audit runs",
            float(snap["findings_emitted_total"]),
        )
        counter(f"{p}_probes_total", "Policy probe executions", float(snap["probes_total"]))
        counter(
            f"{p}_probes_failed_total",
            "Failed policy probes",
            float(snap["probes_failed_total"]),
        )
        counter(
            f"{p}_policies_seeded_total",
            "Policies seeded via /policies/seed",
            float(snap["policies_seeded_total"]),
        )
        counter(
            f"{p}_policies_created_total",
            "Policies created via POST /policies",
            float(snap["policies_created_total"]),
        )
        counter(f"{p}_waivers_total", "Waivers granted", float(snap["waivers_total"]))
        counter(
            f"{p}_scores_written_total",
            "Service scores written",
            float(snap["scores_written_total"]),
        )
        counter(f"{p}_db_errors_total", "Database errors", float(snap["db_errors_total"]))
        counter(
            f"{p}_health_probes_total",
            "Health probe invocations",
            float(snap["health_probes_total"]),
        )
        counter(
            f"{p}_metrics_scrapes_total",
            "Prometheus/metrics scrapes",
            float(snap["metrics_scrapes_total"]),
        )
        gauge(
            f"{p}_policies_enabled_count",
            "Enabled policies in DB",
            float(snap["policies_enabled_count"]),
        )
        gauge(
            f"{p}_open_findings_count",
            "Open findings in DB",
            float(snap["open_findings_count"]),
        )
        gauge(
            f"{p}_completed_runs_count",
            "Completed audit runs in DB",
            float(snap["completed_runs_count"]),
        )
        gauge(f"{p}_avg_pass_rate", "Average pass rate of completed runs", float(snap["avg_pass_rate"]))
        gauge(f"{p}_db_ok", "1 if last DB probe succeeded", 1.0 if snap["db_ok"] else 0.0)

        for path_key, count in (snap.get("requests_by_path") or {}).items():
            safe = str(path_key).replace("\\", "\\\\").replace('"', '\\"')
            lines.append(
                f'{p}_http_requests_by_path_total{{path="{safe}"}} {float(count):g}'
            )
        return "\n".join(lines) + "\n"

    render_prometheus = prometheus_text


# Process-wide singleton used by middleware + handlers.
metrics = MetricsCollector()
METRICS = metrics  # alias for port-guard-style imports


def collect_db_metrics(db_factory: Optional[Callable] = None) -> dict[str, Any]:
    """Query Postgres for business gauges. Fail-open on DB error.

    db_factory: zero-arg contextmanager yielding a psycopg2 connection
                (same shape as app._db). If None, skips DB and returns zeros.
    """
    policies_enabled_count = 0
    open_findings_count = 0
    completed_runs_count = 0
    avg_pass_rate = 0.0
    db_ok = True
    last_db_error: Optional[str] = None

    if db_factory is None:
        metrics.update_business_metrics(db_ok=True, degraded=False)
        return {
            "policies_enabled_count": 0,
            "open_findings_count": 0,
            "completed_runs_count": 0,
            "avg_pass_rate": 0.0,
            "db_ok": True,
            "last_db_error": None,
        }

    try:
        with db_factory() as con, con.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS c FROM compliance_auditor.policies WHERE enabled=1"
            )
            row = cur.fetchone()
            if isinstance(row, Mapping):
                policies_enabled_count = int(row.get("c") or list(row.values())[0] or 0)
            else:
                policies_enabled_count = int((row[0] if row else 0) or 0)

            cur.execute(
                "SELECT COUNT(*) AS c FROM compliance_auditor.findings WHERE status='open'"
            )
            row2 = cur.fetchone()
            if isinstance(row2, Mapping):
                open_findings_count = int(row2.get("c") or list(row2.values())[0] or 0)
            else:
                open_findings_count = int((row2[0] if row2 else 0) or 0)

            cur.execute(
                "SELECT COUNT(*) AS c, COALESCE(AVG(pass_rate),0) AS a "
                "FROM compliance_auditor.runs WHERE status='completed'"
            )
            row3 = cur.fetchone()
            if isinstance(row3, Mapping):
                completed_runs_count = int(row3.get("c") or 0)
                avg_pass_rate = round(float(row3.get("a") or 0), 2)
            elif row3 is not None:
                completed_runs_count = int((row3[0] if len(row3) > 0 else 0) or 0)
                avg_pass_rate = round(float((row3[1] if len(row3) > 1 else 0) or 0), 2)
    except Exception as exc:  # noqa: BLE001 — health must never raise
        db_ok = False
        last_db_error = f"{type(exc).__name__}: {exc}"
        metrics.record_db_error()

    degraded = not db_ok
    metrics.update_business_metrics(
        policies_enabled_count=policies_enabled_count,
        open_findings_count=open_findings_count,
        completed_runs_count=completed_runs_count,
        avg_pass_rate=avg_pass_rate,
        db_ok=db_ok,
        last_db_error=last_db_error,
        degraded=degraded,
    )
    return {
        "policies_enabled_count": policies_enabled_count,
        "open_findings_count": open_findings_count,
        "completed_runs_count": completed_runs_count,
        "avg_pass_rate": avg_pass_rate,
        "db_ok": db_ok,
        "last_db_error": last_db_error,
    }


def fleet_observability_block() -> dict[str, Any]:
    """Static capability flags advertised on /health for fleet scrapers."""
    return {
        "structured_logging": True,
        "structured_logging_format": "json",
        "metrics": True,
        "prometheus": True,
        "health_probe": True,
        "health": True,
        "status": True,
        "service": SERVICE_NAME,
        "version": SERVICE_VERSION,
        "log_path": DEFAULT_LOG_FILE,
        "port": DEFAULT_PORT,
    }


def metrics_counters_block(snap: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compact counter block embedded in /health for the fleet dashboard."""
    s = snap if snap is not None else metrics.snapshot()
    return {
        "requests_total": s["requests_total"],
        "errors_total": s["errors_total"],
        "requests_success": s["requests_success"],
        "health_probes_total": s["health_probes_total"],
        "metrics_scrapes_total": s["metrics_scrapes_total"],
        "audit_runs_total": s["audit_runs_total"],
        "audit_runs_failed_total": s["audit_runs_failed_total"],
        "findings_emitted_total": s["findings_emitted_total"],
        "probes_total": s["probes_total"],
        "probes_failed_total": s["probes_failed_total"],
        "policies_seeded_total": s["policies_seeded_total"],
        "waivers_total": s["waivers_total"],
        "db_errors_total": s["db_errors_total"],
        "uptime_seconds": s["uptime_seconds"],
        "avg_request_duration_ms": s["avg_request_duration_ms"],
        "error_rate": s["error_rate"],
    }


def health_payload(
    *,
    db_factory: Optional[Callable] = None,
    include_db: bool = True,
    checks: list[str] | None = None,
) -> dict[str, Any]:
    """Build fleet-dashboard /health payload including metrics_counters."""
    metrics.record_health_probe()

    if include_db and db_factory is not None:
        biz = collect_db_metrics(db_factory)
    else:
        snap0 = metrics.snapshot()
        biz = {
            "policies_enabled_count": snap0.get("policies_enabled_count", 0),
            "open_findings_count": snap0.get("open_findings_count", 0),
            "completed_runs_count": snap0.get("completed_runs_count", 0),
            "avg_pass_rate": snap0.get("avg_pass_rate", 0.0),
            "db_ok": True,
            "last_db_error": None,
        }

    snap = metrics.snapshot()
    db_ok = bool(biz.get("db_ok", True))
    status = "ok" if db_ok else "degraded"
    check_list = checks or ["http_probe", "code_pattern", "config_check"]
    checks_map = {
        "database": {
            "status": "ok" if db_ok else "error",
            "ok": db_ok,
            "error": biz.get("last_db_error"),
        },
        "policies": {
            "status": "ok",
            "ok": True,
            "enabled": int(biz.get("policies_enabled_count") or 0),
        },
    }
    body: dict[str, Any] = {
        "ok": True,  # process liveness — always true if we answered
        "status": status,
        "service": SERVICE_NAME,
        "version": SERVICE_VERSION,
        "timestamp": utc_now_iso(),
        "time": utc_now_iso(),
        "uptime_seconds": round(uptime_seconds(), 3),
        "db": db_ok,
        "degraded": status == "degraded",
        "checks": check_list,
        "checks_detail": checks_map,
        "dependencies": checks_map,
        "policies": int(biz.get("policies_enabled_count") or 0),
        "policies_enabled_count": int(biz.get("policies_enabled_count") or 0),
        "open_findings_count": int(biz.get("open_findings_count") or 0),
        "completed_runs_count": int(biz.get("completed_runs_count") or 0),
        "avg_pass_rate": float(biz.get("avg_pass_rate") or 0.0),
        "port": DEFAULT_PORT,
        "host": socket.gethostname(),
        "pid": os.getpid(),
        "requests_total": snap["requests_total"],
        "errors_total": snap["errors_total"],
        "metrics": {
            "requests_total": snap["requests_total"],
            "errors_total": snap["errors_total"],
            "audit_runs_total": snap["audit_runs_total"],
            "findings_emitted_total": snap["findings_emitted_total"],
            "probes_total": snap["probes_total"],
            "health_probes_total": snap["health_probes_total"],
            "policies_enabled_count": int(biz.get("policies_enabled_count") or 0),
            "open_findings_count": int(biz.get("open_findings_count") or 0),
            "avg_request_duration_ms": snap["avg_request_duration_ms"],
            "uptime_seconds": snap["uptime_seconds"],
            "error_rate": snap["error_rate"],
        },
        "metrics_counters": metrics_counters_block(snap),
        "observability": fleet_observability_block(),
    }
    if not db_ok and biz.get("last_db_error"):
        body["error"] = str(biz["last_db_error"])[:120]
    return body


def build_status_payload(
    *,
    health: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Operational status combining health + full metrics snapshot."""
    snap = metrics.snapshot()
    h = health or {}
    return {
        "ok": True,
        "status": h.get("status", "ok" if not snap.get("degraded") else "degraded"),
        "service": SERVICE_NAME,
        "version": SERVICE_VERSION,
        "timestamp": utc_now_iso(),
        "uptime_seconds": snap["uptime_seconds"],
        "operations": {
            "total_requests": snap["requests_total"],
            "errors_total": snap["errors_total"],
            "requests_success": snap["requests_success"],
            "error_rate": snap["error_rate"],
            "avg_request_duration_ms": snap["avg_request_duration_ms"],
            "audit_runs_total": snap["audit_runs_total"],
            "findings_emitted_total": snap["findings_emitted_total"],
            "probes_total": snap["probes_total"],
            "waivers_total": snap["waivers_total"],
            "health_probes_total": snap["health_probes_total"],
        },
        "metrics": snap,
        "metrics_counters": metrics_counters_block(snap),
        "health": h,
        "observability": fleet_observability_block(),
    }


# Back-compat aliases
build_health_payload = health_payload
status_payload = build_status_payload

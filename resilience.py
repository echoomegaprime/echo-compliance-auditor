"""Resilience primitives for echo-compliance-auditor.

Contract (harden prompt):
  * network calls: timeout=5, retry=3, backoff=2 (exponential base)
  * structured errors; public API consumers never see retry noise
"""
from __future__ import annotations

import logging
import os
import random
import time
from dataclasses import dataclass
from typing import Any, Callable, TypeVar
from urllib import error as urlerror

logger = logging.getLogger("echo_compliance_auditor.resilience")

T = TypeVar("T")

# Harden contract defaults
DEFAULT_HTTP_TIMEOUT_SEC = float(os.environ.get("ECHO_COMPLIANCE_AUDITOR_HTTP_TIMEOUT", "5"))
DEFAULT_HTTP_TIMEOUT_SEC = min(max(DEFAULT_HTTP_TIMEOUT_SEC, 0.5), 60.0)

DEFAULT_DB_CONNECT_TIMEOUT = int(
    os.environ.get(
        "ECHO_COMPLIANCE_AUDITOR_PG_CONNECT_TIMEOUT",
        os.environ.get("PGCONNECT_TIMEOUT", "5"),
    )
)
DEFAULT_DB_CONNECT_TIMEOUT = min(max(DEFAULT_DB_CONNECT_TIMEOUT, 1), 30)

DEFAULT_STATEMENT_TIMEOUT_MS = int(
    os.environ.get("ECHO_COMPLIANCE_AUDITOR_PG_STATEMENT_TIMEOUT_MS", "30000")
)
DEFAULT_STATEMENT_TIMEOUT_MS = min(max(DEFAULT_STATEMENT_TIMEOUT_MS, 1000), 300_000)

DEFAULT_RETRY_MAX_ATTEMPTS = int(os.environ.get("ECHO_COMPLIANCE_AUDITOR_RETRY_MAX", "3"))
DEFAULT_RETRY_MAX_ATTEMPTS = min(max(DEFAULT_RETRY_MAX_ATTEMPTS, 1), 8)

# backoff=2 means base * 2^(attempt-1)
DEFAULT_RETRY_BASE_SEC = float(os.environ.get("ECHO_COMPLIANCE_AUDITOR_RETRY_BASE", "2.0"))
DEFAULT_RETRY_BASE_SEC = min(max(DEFAULT_RETRY_BASE_SEC, 0.05), 30.0)
DEFAULT_RETRY_MAX_SEC = float(os.environ.get("ECHO_COMPLIANCE_AUDITOR_RETRY_MAX_SEC", "16.0"))
DEFAULT_RETRY_MAX_SEC = min(max(DEFAULT_RETRY_MAX_SEC, 0.5), 120.0)

NETWORK_TIMEOUT = DEFAULT_HTTP_TIMEOUT_SEC
RETRY_ATTEMPTS = DEFAULT_RETRY_MAX_ATTEMPTS
BACKOFF_BASE = DEFAULT_RETRY_BASE_SEC


class ComplianceError(Exception):
    """Base structured error for the compliance auditor."""

    code: str = "compliance_error"
    http_status: int = 500

    def __init__(
        self,
        message: str,
        *,
        detail: str = "",
        code: str | None = None,
        field: str | None = None,
    ) -> None:
        self.message = message
        self.detail = detail
        self.field = field
        if code:
            self.code = code
        super().__init__(message)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": False, "error": self.message, "code": self.code}
        if self.detail:
            out["detail"] = self.detail[:500]
        if self.field:
            out["field"] = self.field
        return out

    def as_error_entry(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
        }
        if self.field:
            entry["field"] = self.field
        if self.detail:
            entry["detail"] = self.detail[:500]
        return entry


class ValidationError(ComplianceError, ValueError):
    """Invalid request input (maps to HTTP 400)."""

    code = "invalid_input"
    http_status = 400

    def __init__(self, message: str, field: str | None = None, detail: str = "") -> None:
        super().__init__(
            message,
            detail=detail or (f"field={field}" if field else ""),
            code="invalid_input",
            field=field,
        )


class DependencyUnavailable(ComplianceError, RuntimeError):
    """Required dependency unreachable after retries (maps to HTTP 503)."""

    code = "dependency_unavailable"
    http_status = 503

    def __init__(self, dependency: str, detail: str = "") -> None:
        self.dependency = dependency
        super().__init__(
            f"{dependency} unavailable",
            detail=detail[:200] if detail else "",
            code="dependency_unavailable",
        )

    def as_dict(self) -> dict[str, Any]:
        out = super().as_dict()
        out["dependency"] = self.dependency
        return out


class TimeoutExceeded(ComplianceError, TimeoutError):
    """Operation exceeded the hard timeout (maps to HTTP 504)."""

    code = "timeout"
    http_status = 504

    def __init__(self, operation: str, timeout_sec: float) -> None:
        super().__init__(
            f"{operation} timed out after {timeout_sec}s",
            code="timeout",
        )


_RETRYABLE_TYPES = (
    TimeoutError,
    ConnectionError,
    ConnectionResetError,
    BrokenPipeError,
    OSError,
    urlerror.URLError,
)

_RETRYABLE_KEYWORDS = (
    "timeout",
    "timed out",
    "connection reset",
    "connection refused",
    "could not connect",
    "server closed the connection",
    "deadlock",
    "lock timeout",
    "too many connections",
    "rate limit",
    "too many requests",
    "temporarily unavailable",
    "serialization failure",
    "503",
    "502",
    "504",
    "429",
    "operationalerror",
    "interfaceerror",
    "ssl",
    "temporary failure",
    "name or service not known",
    "service unavailable",
    "gateway timeout",
    "connection aborted",
    "read timed out",
)


def is_retryable(exc: BaseException) -> bool:
    """Return True for transient network / DB / rate-limit errors."""
    if isinstance(exc, ValidationError):
        return False
    if isinstance(exc, _RETRYABLE_TYPES):
        if isinstance(exc, (FileNotFoundError, NotADirectoryError, PermissionError)):
            return False
        if isinstance(exc, urlerror.HTTPError):
            return exc.code in {408, 425, 429, 500, 502, 503, 504}
        return True
    name = type(exc).__name__.lower()
    if any(tok in name for tok in ("operational", "interface", "timeout", "temporary")):
        return True
    msg = str(exc).lower()
    return any(kw in msg for kw in _RETRYABLE_KEYWORDS)


@dataclass
class RetryPolicy:
    """Exponential backoff: delay = min(base * 2^(n-1), max) * jitter.

    Harden defaults: max_attempts=3, base_delay_sec=2 (backoff=2).
    """

    max_attempts: int = DEFAULT_RETRY_MAX_ATTEMPTS
    base_delay_sec: float = DEFAULT_RETRY_BASE_SEC
    max_delay_sec: float = DEFAULT_RETRY_MAX_SEC
    jitter: bool = True

    def delay_for(self, attempt: int) -> float:
        exp = max(attempt - 1, 0)
        delay = min(self.base_delay_sec * (2**exp), self.max_delay_sec)
        if self.jitter:
            delay *= 0.5 + random.random()
        return delay


def retry_with_backoff(
    fn: Callable[[], T],
    policy: RetryPolicy | None = None,
    *,
    op_name: str = "operation",
    retryable: Callable[[BaseException], bool] | None = None,
    dependency: str | None = None,
) -> T:
    """Run ``fn`` with exponential backoff (retry=3, backoff=2 by default)."""
    policy = policy or RetryPolicy()
    check = retryable or is_retryable
    last_exc: BaseException | None = None
    attempts = max(policy.max_attempts, 1)

    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except BaseException as exc:
            last_exc = exc
            if not check(exc) or attempt >= attempts:
                break
            delay = policy.delay_for(attempt)
            logger.info(
                "retry %s attempt %s/%s after %.3fs: %s",
                op_name,
                attempt,
                attempts,
                delay,
                type(exc).__name__,
            )
            time.sleep(delay)

    assert last_exc is not None
    if dependency and is_retryable(last_exc):
        raise DependencyUnavailable(dependency, detail=str(last_exc)) from last_exc
    raise last_exc


def retry_call(
    fn: Callable[[], T],
    *,
    op_name: str = "operation",
    max_attempts: int | None = None,
    dependency: str | None = None,
) -> T:
    """Convenience wrapper used by app routes and verify greps."""
    policy = RetryPolicy(max_attempts=max_attempts or DEFAULT_RETRY_MAX_ATTEMPTS)
    return retry_with_backoff(fn, policy, op_name=op_name, dependency=dependency)


def pg_connect_kwargs(base: dict[str, Any] | None = None) -> dict[str, Any]:
    """Merge production connect_timeout + statement_timeout into psycopg2 kwargs."""
    out = dict(base or {})
    out["connect_timeout"] = DEFAULT_DB_CONNECT_TIMEOUT
    options = out.get("options", "")
    stmt = f"-c statement_timeout={DEFAULT_STATEMENT_TIMEOUT_MS}"
    if options:
        if "statement_timeout" not in str(options):
            out["options"] = f"{options} {stmt}".strip()
    else:
        out["options"] = stmt
    out.setdefault("application_name", "echo-compliance-auditor")
    return out


def network_timeout() -> float:
    """Hard-capped HTTP timeout (contract: 5s)."""
    return DEFAULT_HTTP_TIMEOUT_SEC


def ok_result(data: dict[str, Any] | None = None) -> tuple[dict[str, Any], list[dict]]:
    """Standard success envelope: (result, errors)."""
    result: dict[str, Any] = {"ok": True}
    if data:
        result.update(data)
    return result, []


def err_result(
    *errors: dict[str, Any] | ComplianceError | str,
    result: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict]]:
    """Standard error envelope: (result, errors)."""
    out: dict[str, Any] = {"ok": False}
    if result:
        out.update(result)
    err_list: list[dict] = []
    for e in errors:
        if isinstance(e, ComplianceError):
            err_list.append(e.as_error_entry())
        elif isinstance(e, dict):
            err_list.append(e)
        else:
            err_list.append({"code": "error", "message": str(e)})
    if err_list and "error" not in out:
        out["error"] = err_list[0].get("message", "error")
        out["code"] = err_list[0].get("code", "error")
    return out, err_list


__all__ = [
    "BACKOFF_BASE",
    "DEFAULT_DB_CONNECT_TIMEOUT",
    "DEFAULT_HTTP_TIMEOUT_SEC",
    "DEFAULT_RETRY_BASE_SEC",
    "DEFAULT_RETRY_MAX_ATTEMPTS",
    "DEFAULT_STATEMENT_TIMEOUT_MS",
    "NETWORK_TIMEOUT",
    "RETRY_ATTEMPTS",
    "ComplianceError",
    "DependencyUnavailable",
    "RetryPolicy",
    "TimeoutExceeded",
    "ValidationError",
    "err_result",
    "is_retryable",
    "network_timeout",
    "ok_result",
    "pg_connect_kwargs",
    "retry_call",
    "retry_with_backoff",
]

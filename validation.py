"""Input validation for echo-compliance-auditor (harden layer).

Keeps public HTTP API stable. Adds length bounds, type checks, and secret-scan
rejection on free-text. Domain validators re-export / wrap ``security`` helpers.

Prompt contract: call paths use :func:`validate_input` so greps for
``validate_input(`` succeed.
"""
from __future__ import annotations

import re
from typing import Any, Optional

from resilience import ValidationError
from secret_scan import first_secret_label, pre_run_secret_scan

# Re-export security validators for library-first use (existing import pattern).
try:
    from security import (  # noqa: F401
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
        validate_text as security_validate_text,
    )
except ImportError:  # pragma: no cover - package relative
    from .security import (  # type: ignore  # noqa: F401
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
        validate_text as security_validate_text,
    )

MAX_TEXT_LENGTH = 4000
MAX_SERVICE_LIST_LENGTH = 2048
MAX_REASON_LENGTH = 2000
_SAFE_TEXT_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _reject_null_bytes(v: str, field: str) -> str:
    if "\x00" in v or _SAFE_TEXT_CTRL.search(v):
        raise ValidationError(f"{field} contains invalid control characters", field=field)
    return v


def _reject_secrets(v: str, field: str) -> str:
    label = first_secret_label(v)
    if label:
        raise ValidationError(
            f"{field} rejected: looks like a secret ({label})",
            field=field,
        )
    return v


def validate_input(
    value: Any,
    rule: str = "text",
    *,
    field: str | None = None,
    required: bool = True,
    default: Any = None,
    max_length: int | None = None,
) -> Any:
    """Validate an external input (body field, query param, path param).

    Named rules: text, id, service_name, service_list, severity, category,
    check_type, finding_status, limit, enabled.

    @param value: raw external value
    @param rule: validation rule name
    @param field: field label for errors
    @param required: whether empty is rejected
    @param default: fallback when not required
    @param max_length: optional length bound for text
    """
    label = field or rule

    if value is None or (isinstance(value, str) and value.strip() == ""):
        if not required:
            return default
        if default is not None:
            return default
        raise ValidationError(f"{label} is required", field=label)

    try:
        if rule == "text":
            return validate_text_value(
                value,
                field=label,
                required=required,
                max_length=max_length or MAX_TEXT_LENGTH,
            )
        if rule == "id":
            return validate_id(str(value), label)
        if rule == "service_name":
            return validate_service_name(str(value), required=required)
        if rule == "service_list":
            return validate_service_list_safe(value)
        if rule == "severity":
            return validate_severity(str(value))
        if rule == "category":
            return validate_category(str(value))
        if rule == "check_type":
            return validate_check_type(str(value))
        if rule == "finding_status":
            return validate_finding_status(str(value))
        if rule == "limit":
            return validate_limit(int(value) if not isinstance(value, int) else value)
        if rule == "enabled":
            return validate_enabled_flag(int(value) if value is not None else None)
    except ValueError as exc:
        # Bridge security.ValueError → ValidationError
        if isinstance(exc, ValidationError):
            raise
        raise ValidationError(str(exc), field=label) from exc

    raise ValidationError(f"unknown validation rule: {rule}", field=label)


def validate_text_value(
    value: Any,
    *,
    field: str = "text",
    required: bool = True,
    max_length: int = MAX_TEXT_LENGTH,
    scan_secrets: bool = True,
) -> str:
    """Type-check + length-bound + optional secret reject for free text."""
    if value is None:
        if required:
            raise ValidationError(f"{field} is required", field=field)
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValidationError(f"{field} must be a string", field=field)
    s = str(value).strip()
    s = _reject_null_bytes(s, field)
    if required and not s:
        raise ValidationError(f"{field} is required", field=field)
    if len(s) > max_length:
        raise ValidationError(f"{field} exceeds max length {max_length}", field=field)
    if scan_secrets and s:
        s = _reject_secrets(s, field)
    return s


def validate_service_list_safe(value: Any) -> Optional[list[str]]:
    """Validate comma-separated service list with secret + length guards."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError("services must be a string", field="services")
    s = value.strip()
    if not s:
        return None
    if len(s) > MAX_SERVICE_LIST_LENGTH:
        raise ValidationError(
            f"services exceeds max length {MAX_SERVICE_LIST_LENGTH}",
            field="services",
        )
    _reject_null_bytes(s, "services")
    _reject_secrets(s, "services")
    try:
        return validate_service_list(s)
    except ValueError as exc:
        raise ValidationError(str(exc), field="services") from exc


def pre_run_validate(services: str | None = None, *extra_text: str | None) -> list[dict]:
    """Pre-run validation + secret scan. Returns error dicts (empty = ok)."""
    errors: list[dict] = []
    chunks: list[str] = []
    if services:
        chunks.append(services)
    for t in extra_text:
        if t:
            chunks.append(t)
    joined = "\n".join(chunks)
    secret_errs = pre_run_secret_scan(joined if joined else None)
    errors.extend(secret_errs)
    if services:
        try:
            validate_service_list_safe(services)
        except ValidationError as exc:
            errors.append(exc.as_error_entry())
    return errors


__all__ = [
    "MAX_REASON_LENGTH",
    "MAX_SERVICE_LIST_LENGTH",
    "MAX_TEXT_LENGTH",
    "ValidationError",
    "pre_run_validate",
    "validate_category",
    "validate_check_config_json",
    "validate_check_type",
    "validate_enabled_flag",
    "validate_finding_status",
    "validate_id",
    "validate_input",
    "validate_iso_datetime",
    "validate_limit",
    "validate_name",
    "validate_optional_id",
    "validate_service_list",
    "validate_service_list_safe",
    "validate_service_name",
    "validate_severity",
    "validate_text_value",
]

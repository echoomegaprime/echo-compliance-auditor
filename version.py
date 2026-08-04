#!/usr/bin/env python3
"""Canonical service version for echo-compliance-auditor.

Isolated module so partial deploys cannot drop SERVICE_VERSION from a large
security.py rewrite. Import this (or getattr on security) — never hardcode
version strings in more than one place.

Lineage tags (must remain in the string for fleet gates):
  * security — parameterized SQL, vault secrets, tiered authz, headers
  * typed    — mypy --strict / AuthContext typing surface
  * harden   — secret_scan + timeout/retry + free-text reject
"""

from __future__ import annotations

# Single source of truth for HTTP /health, /version, headers, and library API.
# Security pass 2026-07-29 (prompt id=26537 retry): 1.5.1 re-tag + XSS sanitize + no query-key.
SERVICE_VERSION = "1.5.1-security-typed-harden"
__version__ = SERVICE_VERSION

__all__ = ["SERVICE_VERSION", "__version__"]

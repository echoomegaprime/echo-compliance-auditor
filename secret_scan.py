"""Secret scanner for echo-compliance-auditor.

Pre-run gate + free-text rejection. Regex corpus aligned with fleet vault-secrets
patterns (echo-audit / echo-engine-reconcile / secrets_vault/fleet_secret_sweep).

Used by:
  * validation (policy text, waiver reason, service list free-text)
  * audit pre-run secret scan
  * verify_hardening static tree scan
  * CI / smoke gates
"""
from __future__ import annotations

import argparse
import math
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional

# High-signal credential patterns (vault-secrets / fleet regexes).
# Short local-dev defaults like password ``echo`` are intentionally not matched.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "aws_secret_key",
        re.compile(r"(?i)aws.{0,12}secret.{0,24}['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}"),
    ),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("stripe_live_key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("stripe_test_key", re.compile(r"\bsk_test_[0-9A-Za-z]{16,}\b")),
    ("google_oauth_secret", re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b")),
    (
        "openai_key",
        re.compile(r"\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b"),
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "generic_api_key",
        re.compile(
            r"(?i)(api[_\-]?key|apikey|x-echo-api-key)\s*[:=]\s*['\"]?[A-Za-z0-9\-_]{24,}"
        ),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)authorization\s*[:=]\s*['\"]?bearer\s+[A-Za-z0-9\-_\.=]{20,}"),
    ),
    (
        "db_dsn_password",
        re.compile(
            r"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^:\s/]{1,64}:[^@\s/]{12,}@"
        ),
    ),
    ("sovereign_key", re.compile(r"\bsk_sovereign_[A-Za-z0-9_\-]{12,}\b")),
    (
        "generic_secret_assign",
        re.compile(
            r"(?i)(secret|private_key|passwd|password)\s*[:=]\s*['\"][^'\"]{16,}['\"]"
        ),
    ),
    (
        "twilio_auth_token_assign",
        re.compile(
            r"(?i)(twilio[_\-]?token|auth[_\-]?token)\s*[:=]\s*['\"][A-Za-z0-9]{32,}['\"]"
        ),
    ),
]

_ENTROPY_THRESHOLD = 4.6
_HIGH_ENTROPY_MIN_LEN = 40
_BASE64ISH = re.compile(r"^[A-Za-z0-9+/=_\-]{40,}$")

_SKIP_DIR_NAMES = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
    "bak",
}
_SCAN_SUFFIXES = {
    ".py",
    ".sh",
    ".env",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".service",
    ".md",
    ".txt",
    ".sql",
    ".conf",
}


@dataclass(frozen=True)
class Finding:
    kind: str
    path: str
    line: int
    snippet: str

    def as_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "path": self.path,
            "line": self.line,
            "snippet": self.snippet,
        }


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _high_entropy_token(text: str) -> Optional[str]:
    for token in re.findall(
        r"[A-Za-z0-9+/=_\-]{" + str(_HIGH_ENTROPY_MIN_LEN) + r",}", text
    ):
        tok = str(token)
        if _BASE64ISH.match(tok) and _shannon_entropy(tok) >= _ENTROPY_THRESHOLD:
            return tok[:8] + "…"
    return None


def scan_text(
    text: str, *, path: str = "<input>", check_entropy: bool = True
) -> list[Finding]:
    """Return findings for secrets in *text*. Empty list means clean."""
    if not isinstance(text, str) or not text:
        return []
    findings: list[Finding] = []
    lines = text.splitlines() or [text]
    for i, line in enumerate(lines, start=1):
        for kind, pattern in _PATTERNS:
            m = pattern.search(line)
            if m:
                snippet = m.group(0)
                if len(snippet) > 48:
                    snippet = snippet[:24] + "…" + snippet[-8:]
                findings.append(Finding(kind=kind, path=path, line=i, snippet=snippet))
        if check_entropy:
            frag = _high_entropy_token(line)
            if frag:
                findings.append(
                    Finding(kind="high_entropy_token", path=path, line=i, snippet=frag)
                )
    return findings


def first_secret_label(text: str) -> Optional[str]:
    """Return the first finding kind for free-text request validation, or None."""
    found = scan_text(text, path="<request>", check_entropy=True)
    return found[0].kind if found else None


def _iter_scan_files(root: Path) -> Iterator[Path]:
    root = root.resolve()
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if any(part in _SKIP_DIR_NAMES for part in p.parts):
            continue
        # Skip backup / pre-harden snapshots
        if ".bak" in p.name or p.name.startswith("app.py.bak") or p.name.startswith("bak_"):
            continue
        if p.suffix.lower() not in _SCAN_SUFFIXES and p.name not in (
            "Dockerfile",
            "Makefile",
            ".env",
            ".env.example",
        ):
            continue
        try:
            if p.stat().st_size > 2_000_000:
                continue
        except OSError:
            continue
        yield p


def scan_path(root: Path | str, *, check_entropy: bool = False) -> list[Finding]:
    """Scan a file or directory tree for secret patterns."""
    findings: list[Finding] = []
    root_path = Path(root)
    for path in _iter_scan_files(root_path):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path)
        findings.extend(scan_text(text, path=rel, check_entropy=check_entropy))
    return findings


def scan_paths(
    paths: Iterable[Path | str], *, check_entropy: bool = False
) -> list[Finding]:
    out: list[Finding] = []
    for p in paths:
        out.extend(scan_path(p, check_entropy=check_entropy))
    return out


def assert_clean(
    root: Path | str, *, allow_kinds: set[str] | None = None
) -> list[Finding]:
    """Scan *root* and return findings not in *allow_kinds*. Empty = pass."""
    allow = allow_kinds or set()
    return [f for f in scan_path(root) if f.kind not in allow]


def pre_run_secret_scan(payload: str | None) -> list[dict[str, object]]:
    """Pre-run gate: scan free-text inputs before audit / mutations.

    Returns a list of error dicts (empty = clean).
    """
    if not payload:
        return []
    label = first_secret_label(payload)
    if not label:
        return []
    return [
        {
            "code": "secret_detected",
            "field": "input",
            "message": f"rejected: looks like a secret ({label})",
            "kind": label,
        }
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="echo-compliance-auditor secret scan")
    parser.add_argument("path", nargs="?", default=".", help="file or directory to scan")
    parser.add_argument("--max-secrets", type=int, default=0, help="fail if findings > N")
    parser.add_argument("--entropy", action="store_true", help="enable entropy checks")
    args = parser.parse_args(argv)
    findings = scan_path(args.path, check_entropy=args.entropy)
    # Ignore pattern definitions in this module and tests
    filtered = [
        f
        for f in findings
        if Path(f.path).name
        not in {"secret_scan.py", "test_hardening.py", "test_security.py", "verify_hardening.py"}
    ]
    for f in filtered[:50]:
        print(f"{f.kind}\t{f.path}:{f.line}\t{f.snippet}")
    if len(filtered) > args.max_secrets:
        print(f"FAIL: {len(filtered)} findings (max={args.max_secrets})", file=sys.stderr)
        return 1
    print(f"OK: {len(filtered)} findings (max={args.max_secrets})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "Finding",
    "assert_clean",
    "first_secret_label",
    "pre_run_secret_scan",
    "scan_path",
    "scan_paths",
    "scan_text",
]

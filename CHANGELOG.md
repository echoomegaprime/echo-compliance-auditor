# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`.
- Hosted CI (`.github/workflows/ci.yml`): runs the Python test suite and the Worker
  typecheck + test suite as two independent jobs on every push and pull request.
- Issue templates (bug report, feature request) and a pull-request template.

### Security

- Bumped `hono` from `^4.12.8` (resolved `4.12.x`, vulnerable) to `^4.13.1`, clearing
  every high-severity `npm audit` finding against the production Worker dependency
  (cookie validation, JWT `NumericDate` handling, ReDoS, cache/IP-restriction bypasses,
  and more — see `GHSA-26pp-8wgv-hjvm` and related advisories). Verified both the Python
  suite and the Worker `tsc --noEmit && node --test` suite still pass after the bump.
- `esbuild`/`sharp`/`undici`/`ws` remain flagged by `npm audit`, all as transitive
  dev-only dependencies of `wrangler`/`miniflare` (never shipped in the deployed Worker
  bundle). Fixing them requires a `wrangler` major-version bump that conflicts with the
  pinned `@cloudflare/workers-types` range; deferred rather than forced through
  unverified, since a broken `wrangler deploy` against a live D1-backed Worker is a
  worse outcome than a documented dev-tooling gap.

### Fixed

- Corrected `package.json`'s stale `"license": "ISC"` (leftover from the original
  scaffold) to point at the real `LICENSE` file.

## [Prior history]

- 2026-08-04 — Fail closed on missing credentials.
- 2026-03-28 — Added security response headers (HSTS, X-Content-Type-Options,
  X-Frame-Options); added a root route returning 200 JSON service info; config and
  hardening updates.
- 2026-03-25 — Initial release.

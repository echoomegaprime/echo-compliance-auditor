# Security policy

Echo Compliance Auditor ships as two runtimes — a FastAPI service on FORGE and a Cloudflare
Worker — that must enforce an identical fail-closed internal authentication boundary. A
divergence between the two is itself a security defect.

## Supported version

Security fixes target the current `main` branch and the currently deployed release of both
runtimes. Historical commits are retained for evidence and are not patched in place.

## Report a vulnerability

Do not open a public issue for a suspected vulnerability. Send a private report to
`security@echo-op.com` with:

- affected revision, endpoint, and which runtime (Python or Worker);
- reproduction steps and expected impact;
- whether the shared fail-closed authentication boundary, `PGPASSWORD`/`ECHO_API_KEY`
  handling, or a divergence between the two runtimes may be involved;
- safe contact details for follow-up.

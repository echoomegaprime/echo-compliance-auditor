# Contributing

Thank you for improving Echo Compliance Auditor. This is a public, proprietary compliance-audit
project: contributions are welcome for review, but repository visibility does not grant a
general use or redistribution license.

## Development path

1. Open an issue describing the compliance-audit invariant being improved.
2. Create a focused branch from current `main`.
3. Add a failing test before changing the shared fail-closed authentication boundary — in
   either runtime, since both must stay in sync.
4. Validate both runtimes before opening a pull request:

   ```powershell
   python -m pip install -r requirements-dev.txt
   python -m pytest -q
   npm install
   npm test
   ```

5. Open a pull request using the repository template and include exact test output from both
   runtimes.

## Pull-request requirements

- No secrets, private evidence, customer data, or personal information are included.
- No stubs, placeholders, skipped security checks, or self-asserted readiness.
- Changes to one runtime's authentication boundary are mirrored in the other, or the divergence
  is explicitly justified.

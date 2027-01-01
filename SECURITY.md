# Security

This repository is a detector for synthetic identity-provider logs. It is a portfolio and research tool, not a production control plane.

## What it does not do

- It does not revoke sessions or tokens at an identity provider.
- It does not authenticate callers. The demo receiver binds to loopback and verifies SET signatures.
- Demo signing keys written by `ttd keygen` are local files. They are unfit for production.

## Handling of log data

- Token secrets are not required. Identifiers in human-readable detection output are hashed.
- Input lines are capped at 1 MiB. Feeds are capped at 1,000,000 lines.
- The SET receiver caps request bodies at 64 KiB, rejects `alg` values other than ES256, requires `typ=secevent+jwt`, and rejects replayed `jti` values.

## Reporting

If you find a vulnerability in this repository, open a private GitHub security advisory on `jakekiernan/token-theft-detector` or email the address on the GitHub profile for `jakekiernan`. Do not file a public issue for an unfixed vulnerability.

Please include the affected command or package, a minimal reproduction on synthetic data, and the impact you observed.

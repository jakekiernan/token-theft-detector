# Security

This is a log detector for synthetic IdP events. It does not revoke sessions.

## Out of scope

- No IdP API calls and no session revocation.
- The transmitter and demo receiver bind to loopback. Stream management requires a bearer token. Push endpoints default to loopback.
- The demo receiver checks SET signatures. It does not authenticate callers.
- Keys from `ttd keygen` are local files. Do not reuse them.
- SQLite state files hold session and token identifiers from the ingested logs.

## Input and output

- Token secrets are not required. Stdout hashes session and token identifiers.
- Lines are capped at 1 MiB. Feeds are capped at 1,000,000 lines.
- The receiver caps bodies at 64 KiB, accepts only ES256, requires `typ=secevent+jwt`, and acknowledges a repeated `jti` without storing it twice.

## Reporting

Open a private GitHub security advisory on `jakekiernan/token-theft-detector`, or use the email on the `jakekiernan` GitHub profile. Do not file a public issue for an unfixed bug.

Include the command or package, a synthetic repro, and the impact.

# Security

This is a log detector for synthetic IdP events. It does not revoke sessions.

## Out of scope

- No IdP API calls and no session revocation.
- The demo receiver binds to loopback and checks SET signatures. It does not authenticate callers.
- Keys from `ttd keygen` are local files. Do not reuse them.

## Input and output

- Token secrets are not required. Stdout hashes session and token identifiers.
- Lines are capped at 1 MiB. Feeds are capped at 1,000,000 lines.
- The receiver caps bodies at 64 KiB, accepts only ES256, requires `typ=secevent+jwt`, and rejects a replayed `jti`.

## Reporting

Open a private GitHub security advisory on `jakekiernan/token-theft-detector`, or use the email on the `jakekiernan` GitHub profile. Do not file a public issue for an unfixed bug.

Include the command or package, a synthetic repro, and the impact.

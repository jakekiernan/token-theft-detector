# Contributing

Synthetic data and public specs only.

## Setup

Go 1.27.5 or a later 1.27 patch.

```bash
make test
make lint
make demo
```

CI runs `golangci-lint` v2.16.0 and `govulncheck`.

## Rules

- No new dependencies without a reason.
- Detection changes need a table-driven test and a negative case.
- Do not commit real IdP logs, tenant IDs, or signing keys.
- If a tunable or metric changes, update `docs/detections.md` and the README.

Say which false positives or false negatives move.

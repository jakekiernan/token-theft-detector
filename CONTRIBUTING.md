# Contributing

This is a public portfolio repository. Contributions should stay on synthetic data and public specifications.

## Setup

Go 1.27.5 or the current 1.27 patch release is required.

```bash
make test
make lint
make demo
```

`golangci-lint` v2.16.0 and `govulncheck` are used in CI.

## Expectations

- Keep the module free of unnecessary dependencies.
- Add table-driven tests for detection changes, including a negative case.
- Do not commit real IdP logs, tenant IDs, employee data, or signing keys.
- Update `docs/detections.md` and the README when a tunable or metric changes.
- Run `gofmt` and `make lint` before opening a pull request.

## Pull requests

Describe the security tradeoff, not only the code change. If a detection becomes stricter or looser, say which false positives or false negatives move.

# token-theft-detector

Reads IdP event logs, flags session and refresh-token theft, and emits signed CAEP Security Event Tokens through an OpenID SSF 1.0 transmitter. Adapters accept synthetic Okta System Log-style and Entra sign-in-style JSON. Everything in this repo is synthetic.

## Quickstart

Go 1.27.5 or a later 1.27 patch. Offline.

```bash
make demo
```

Builds both binaries, starts a loopback SSF transmitter and SET receiver, generates Okta-style logs, runs detection against a SQLite state file, prints precision/recall, reopens that state file, then runs stream mode.

## Detections

| ID | Signal | Severity |
| --- | --- | --- |
| TTD-001 | Refresh token reuse after rotation (RFC 9700) | critical |
| TTD-002 | Session replay from a new device, or ASN and user agent together | high |
| TTD-003 | Impossible travel within one session | high |
| TTD-004 | One session on two ASNs inside the concurrency window | high |
| TTD-005 | Use after logout or revocation | critical |
| TTD-006 | Token minting burst per client | medium |

Tunables: [docs/detections.md](docs/detections.md). Schema: [docs/schema.md](docs/schema.md). Design notes: [docs/plan.md](docs/plan.md).

## Example output

`make demo`, seed 42, Okta-style logs:

```
2026-06-02T00:09:00Z TTD-001 severity=critical subject=family/dae00119a23f event=evt-000606 retired refresh token presented after rotation
2026-06-02T10:55:00Z TTD-005 severity=critical subject=session/6c4871cc026a event=evt-000628 successful use after logout or revocation
events=632 detections=63 parse_errors=0 skew_rejects=0 duplicate_ids=0 evicted_sessions=0
```

Subject IDs are hashed. The receiver accepted 64 verified SETs: one verification event and 63 CAEP events.

## Precision and recall

Default dataset: 632 events, 41 labeled attacks, seed 42. Repeated alerts for the same rule and subject count once. Same numbers for normalized, Okta-style, and Entra-style encodings:

```
rule     tp  fp  fn  precision  recall
TTD-001   8   0   0      1.000   1.000
TTD-002   8   0   0      1.000   1.000
TTD-003   8   6   0      0.571   1.000
TTD-004   8  16   0      0.333   1.000
TTD-005   8   0   0      1.000   1.000
TTD-006   1   0   0      1.000   1.000
overall  41  22   0      0.651   1.000
```

Recall is 1.000 here. TTD-003 and TTD-004 lose precision because the generator includes VPN jumps and mobile ASN handoffs.

`go test -race -coverprofile=coverage.out ./...` reported 65.6% statement coverage.

## False positives

Token lineage is the strong signal when the IdP logs rotation. Geo and ASN are not.

- **Mobile.** ASN and IP change while device and UA stay put. TTD-002 ignores ASN-only changes. TTD-004 fires on an ASN split inside three minutes, so a fast handoff is a false positive. Ten of those are in the default set.
- **VPN.** A connect can jump continents and change ASN. That looks like TTD-003 and TTD-004. Six VPN jumps account for the TTD-003 false positives and six of the TTD-004 false positives.
- **CGNAT.** Many users share one address. TTD-004 keys off session ID and ASN, not shared IP. An attacker who stays on the same ASN will not trip it.
- **Refresh retries.** A client retrying a rotated refresh token after a lost response looks like theft. `reuse_grace` can hide immediate retries. Default is zero: a grace window is also a replay window.
- **Skew and order.** TTD-005 ignores use within two minutes of revocation. Batch sorts by timestamp. Stream holds a two-minute reorder buffer and, in stream mode, drops timestamps more than 24 hours ahead of the process clock.

In-memory runs use a 24 hour session TTL. `--state` defaults session and family TTL to 168 hours so a restart can still see a slow reuse. The default dataset runs longer than 24 hours, so an in-memory run reports evictions. A late reuse after eviction is a miss.

## Architecture

```mermaid
flowchart LR
  SYN[Synthetic generator] --> OKTA[Okta-style JSONL]
  SYN --> ENTRA[Entra-style JSONL]
  SYN --> NORM[Normalized JSONL]
  SYN --> LABELS[Attack labels]
  OKTA --> ADP[Adapters]
  ENTRA --> ADP
  NORM --> ADP
  ADP --> REORDER[Reorder buffer]
  REORDER --> ENG[Engine]
  ENG --> STATE[SQLite or memory state]
  ENG --> DET[Detections]
  DET --> TX[SSF transmitter]
  TX --> RX[Loopback receiver]
  DET --> EVAL[Precision / recall]
  LABELS --> EVAL
```

Batch sorts a file, then runs the engine. Stream reads lines, applies the reorder buffer, and emits as events become ready.

A detection becomes an RFC 8417 SET (`alg=ES256`, `typ=secevent+jwt`) with CAEP `session-revoked`, or `token-claims-change` for TTD-006. `sub_id` is an RFC 9493 complex subject. The transmitter publishes SSF 1.0 metadata, JWKS, stream create/read/update/delete, status, subjects, and verification. Delivery is RFC 8935 push or RFC 8936 poll. The receiver checks signature, type, issuer, audience, and required claims.

`--state` opens a SQLite file in WAL mode and writes session baselines and refresh-token family lineage after each event.

## Other commands

```bash
make test
make lint
make eval
./bin/ttd rules
./bin/ttd synth --out /tmp/entra --format entra --seed 42
./bin/ttd detect --in /tmp/entra/events.jsonl --format entra
./bin/ttd synth --out /tmp/normalized --format normalized --seed 42
./bin/ttd stream --format normalized --state /tmp/ttd-state.db < /tmp/normalized/events.jsonl
./bin/ttd serve --listen 127.0.0.1:8788 --key .demo/keys/set-signer.pem --token demo-ssf-token --iss http://127.0.0.1:8788
```

`--ssf` and `--token` publish detections to a running transmitter. `--receiver` still posts a signed SET to a loopback URL. Push endpoints default to loopback.

## Limits

- No live Okta or Entra connector.
- Demo keys, the bearer token, and loopback HTTP are for local interop, not a public deployment.
- Entra sign-in logs often omit refresh-token lineage. TTD-001 needs those fields.
- Lat/lon and ASN come from the log. No GeoIP database.

## Container

```bash
docker build -t token-theft-detector .
docker run --rm token-theft-detector rules
```

## License

Apache-2.0. See [LICENSE](LICENSE).

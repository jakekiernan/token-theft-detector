# token-theft-detector

`token-theft-detector` reads identity-provider event logs, finds session and refresh-token theft, and emits signed OpenID Shared Signals / CAEP Security Event Tokens. It ships adapters for synthetic Okta System Log-style and Entra sign-in-style JSON, a labeled attack generator, batch and streaming modes, and a local receiver that verifies delivery. All data in this repository is synthetic.

## 30-second quickstart

Go 1.27.5 (or the current 1.27 patch) is required. The demo is offline.

```bash
make demo
```

That command builds the binaries, starts a loopback SET receiver, generates Okta-style logs, runs detection, prints precision and recall, runs stream mode, and checks that the receiver accepted the signed events.

## What it detects

| ID | Signal | Severity |
| --- | --- | --- |
| TTD-001 | Refresh token reuse after rotation (RFC 9700) | critical |
| TTD-002 | Session replay from a new device, or ASN and user agent together | high |
| TTD-003 | Impossible travel within one session | high |
| TTD-004 | Concurrent use of one session from divergent ASNs | high |
| TTD-005 | Token or session use after logout or revocation | critical |
| TTD-006 | Token minting burst per client | medium |

Details, tunables, and rationale: [docs/detections.md](docs/detections.md). Schema and adapter limits: [docs/schema.md](docs/schema.md). Design record: [docs/plan.md](docs/plan.md).

## Example output

From `make demo` on the default seed (`42`), Okta-style synthetic logs:

```
2026-06-02T00:09:00Z TTD-001 severity=critical subject=family/dae00119a23f event=evt-000606 retired refresh token presented after rotation
2026-06-02T10:55:00Z TTD-005 severity=critical subject=session/6c4871cc026a event=evt-000628 successful use after logout or revocation
events=632 detections=63 parse_errors=0 skew_rejects=0 duplicate_ids=0 evicted_sessions=24
```

Subject identifiers in this output are hashed. The receiver accepted 63 verified SETs.

## Measured precision and recall

`make eval` scores the default synthetic dataset (632 events, 41 labeled attacks, seed 42). Matching collapses repeated alerts for the same rule and subject. Numbers below are from that run, for normalized, Okta-style, and Entra-style encodings of the same dataset:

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

Recall is 1.000 on this set. Precision is pulled down by TTD-003 and TTD-004. That is intentional: the generator includes benign VPN egress jumps and mobile ASN handoffs.

`go test -race -coverprofile=coverage.out ./...` reported **74.8%** statement coverage on the same tree.

## False-positive tradeoffs

Network signals are heuristic. Token lineage signals are stronger when the IdP logs rotation.

- **Mobile networks.** A phone can change ASN and IP while the device and user agent stay the same. TTD-002 ignores ASN-only changes. TTD-004 treats an ASN split inside three minutes as concurrent use, so a fast carrier handoff is a false positive. Ten such handoffs are in the default set.
- **VPNs.** Connecting a VPN can move a session across continents in seconds and change ASN. That looks like impossible travel and concurrent divergent networks. Six VPN jumps are in the default set and account for the TTD-003 false positives and six of the TTD-004 false positives.
- **CGNAT.** Many users share one address. TTD-004 keys off session ID and ASN, not shared IP, so unrelated users behind CGNAT do not look like one stolen session. The cost is weaker evidence when an attacker stays on the same ASN.
- **Refresh retries.** A client that retries a rotated refresh token after a lost response is indistinguishable from theft. `reuse_grace` can suppress immediate retries; the default is zero because a grace window is also an evasion window.
- **Clock skew and ordering.** TTD-005 ignores use within two minutes of revocation. Batch mode sorts by timestamp. Stream mode holds a two-minute reorder buffer and rejects timestamps more than 24 hours ahead of the process clock.

Bounded memory (24h session TTL, hard caps) can evict state before a late reuse. The default dataset spans more than 24 hours, so the run reports session evictions. That is a false-negative tradeoff, not a crash.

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
  ADP --> REORDER[Bounded reorder buffer]
  REORDER --> ENG[Detection engine]
  ENG --> STATE[TTL and capacity-capped state]
  ENG --> DET[Detections]
  DET --> SET[ES256 SET signer]
  SET --> RX[Loopback SSF receiver]
  DET --> EVAL[Precision and recall]
  LABELS --> EVAL
```

Batch mode sorts a file by timestamp and runs the engine. Stream mode reads JSON lines, applies the reorder buffer, and emits detections as events become ready. Both modes share the same engine and state bounds.

On detection the engine signs an RFC 8417 SET (`alg=ES256`, `typ=secevent+jwt`) with CAEP `session-revoked` or, for TTD-006, `token-claims-change`. The demo receiver checks signature, type, issuer, audience, and `jti` replay.

## Other commands

```bash
make test
make lint
make eval
./bin/ttd rules
./bin/ttd synth --out /tmp/entra --format entra --seed 42
./bin/ttd detect --in /tmp/entra/events.jsonl --format entra
./bin/ttd stream --format normalized < /tmp/events.jsonl
```

`ttd detect --key` and `--receiver` sign and push SETs. The receiver URL must be loopback.

## Limits

- No live Okta or Entra API connector. Adapters parse exported-style JSON only.
- No persistent state. Restarting the process forgets sessions and token families.
- Demo keys and the loopback receiver are not a production SSF transmitter.
- Public Entra sign-in records often omit refresh-token family lineage. TTD-001 needs those fields.
- Geo and ASN values are taken from the log. This tool does not ship a GeoIP database.

## Container

```bash
docker build -t token-theft-detector .
docker run --rm token-theft-detector rules
```

## License

Apache-2.0. See [LICENSE](LICENSE).

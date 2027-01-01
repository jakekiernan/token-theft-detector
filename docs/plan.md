# Plan: token-theft-detector

This document is the design record written before implementation. Later docs describe what actually shipped. If a claim here and a claim in the README disagree, the README and the tests win.

## Goal

Build an offline detector that reads identity-provider event logs, finds session and refresh-token theft, and emits signed Shared Signals / CAEP Security Event Tokens. The artifact is a public portfolio piece: synthetic data only, no employer material, Apache-2.0.

The detector is a log consumer. It does not sit in the token path, does not call Okta or Entra APIs, and does not revoke sessions itself. Revocation is a recommendation carried in a CAEP event for a receiver that already has that authority.

## Language

**Go 1.27.x (current stable patch).**

Reasons:

- The core problem is a long-running, stateful stream processor with hard memory bounds. Go's concurrency model, race detector, and explicit data structures fit that better than a notebook-style Python pipeline.
- A single static binary makes `make demo` and the container image simple and fully offline.
- Standard library coverage is enough for JSON, HTTP, TLS, and ECDSA. The module can stay small, which matters for a security tool that hiring managers will scan.
- Table-driven tests, `govulncheck`, and `golangci-lint` are the expected bar for this kind of Go service.

Python would be faster to sketch and stronger for ad-hoc data analysis. Precision/recall here is a closed evaluation over a labeled synthetic set, so that advantage is small. The streaming, signing, and bounded-state requirements dominate the language choice.

## Scope

In scope:

- Normalized event schema for authentication, session, and token lifecycle events.
- Adapters for realistic synthetic Okta System Log-style JSON and Entra ID sign-in-style JSON, plus a native normalized JSON adapter.
- Synthetic log generator that mixes benign traffic with labeled attacks, including false-positive-prone benign patterns (mobile handoff, VPN egress, CGNAT).
- Six detections, each with ID, severity, description, rationale, and tunables:
  1. Refresh token reuse after rotation (OAuth 2.0 Security BCP / RFC 9700).
  2. Session token replay from a new device, ASN, or user agent mid-session.
  3. Impossible travel within one session.
  4. Concurrent use of one session from divergent networks.
  5. Token or session use after logout or revocation.
  6. Anomalous token minting bursts per client.
- Batch mode (files) and streaming mode (JSON lines on stdin or a growing file), sharing one engine.
- Stateful windows with TTL eviction and hard caps on tracked sessions, token families, and clients.
- On detection: signed SETs (RFC 8417) carrying CAEP `session-revoked` and/or `token-claims-change`, plus a small local receiver that verifies signatures and prints delivery.
- Precision and recall on the labeled synthetic dataset, reported in the README from an actual `make eval` run.
- Negative tests: malformed logs, clock skew, out-of-order events, evasion attempts.
- CLI, Makefile demo, Dockerfile, CI, SECURITY.md, CONTRIBUTING.md.

Out of scope (deferred, and documented as such):

- Live Okta / Entra API polling or Event Hooks.
- Persistent state stores (Redis, disk snapshots). Process memory only.
- Multi-tenant SaaS, authn for the detector API, or a production SSF transmitter (stream management, JWKS publication over HTTPS, push retries with backoff queues).
- Automatic session revocation against a real IdP.
- User-and-entity behavior analytics beyond the six detections.
- GeoIP database shipping. Synthetic logs carry lat/lon and ASN; adapters pass those through when present.

## Architecture

```mermaid
flowchart LR
  subgraph ingest
    OKTA[Okta-style JSONL]
    ENTRA[Entra-style JSONL]
    NORM[Normalized JSONL]
    ADP[Adapters]
    OKTA --> ADP
    ENTRA --> ADP
    NORM --> ADP
  end

  SYN[Synthetic generator] --> OKTA
  SYN --> ENTRA
  SYN --> LABELS[Attack labels]

  ADP --> REORDER[Bounded reorder buffer]
  REORDER --> ENG[Detection engine]
  ENG --> STATE[Bounded session / token / client state]
  ENG --> DET[Detections]
  DET --> SET[SET signer RFC 8417]
  SET --> RX[Local SSF receiver]
  DET --> EVAL[Precision / recall]
  LABELS --> EVAL
```

Packages (planned):

| Package | Role |
| --- | --- |
| `cmd/ttd` | CLI: `detect`, `stream`, `synth`, `eval`, `keygen` |
| `cmd/ssf-receiver` | Local SET receiver |
| `internal/schema` | Normalized event types and validation |
| `internal/adapter` | Okta, Entra, native JSON |
| `internal/synth` | Benign traffic + labeled attacks |
| `internal/detect` | Engine and the six detections |
| `internal/state` | TTL maps with capacity caps |
| `internal/ssf` | SET encode/sign/verify, CAEP payloads, HTTP push |
| `internal/eval` | Match detections to labels, precision/recall |
| `internal/geo` | Haversine distance |

Batch and stream share the engine. Batch reads a file, optionally sorts by timestamp within a skew window, then feeds the engine. Stream reads JSON lines and uses a bounded reorder buffer keyed by event time so modest out-of-order delivery does not create false "use after revoke" or missed reuse.

## Normalized event schema

Every adapter emits the same record. Token values are never required; identifiers are opaque IDs or hashes as they appear in IdP logs.

Required fields:

- `event_id` — unique within the feed
- `timestamp` — RFC 3339 UTC
- `source` — `okta`, `entra`, or `normalized`
- `event_type` — one of: `session_start`, `session_end`, `session_use`, `token_issue`, `token_refresh`, `token_use`, `token_revoke`, `logout`
- `outcome` — `success` or `failure`
- `actor_id` — user identifier
- `client_id` — OAuth client or application

Optional but used by detections:

- `session_id`, `token_id`, `token_family_id`, `refresh_token_id`, `parent_refresh_token_id`
- `ip`, `asn`, `user_agent`, `device_id`
- `lat`, `lon`, `city`, `country`
- `network_tags` — synthetic hints such as `vpn`, `mobile`, `cgnat` (never trusted as a security control; used only so evaluation can explain false positives)

Malformed records are rejected with a counted parse error. The engine continues. A detection run fails closed only when the input cannot be opened or the signing key cannot be loaded.

## Threat model summary

Assets:

- Session cookies / session IDs
- Refresh tokens and the access tokens minted from them
- Integrity of detection output (SETs)

Adversaries:

- Attacker who stole a refresh token and races the legitimate client (reuse after rotation)
- Attacker who stole a session token and replays it from another device or network
- Attacker who uses a token after the user logged out or an admin revoked it
- Attacker who mints tokens in a burst after compromising a client credential or a user session
- Attacker who tries to evade detection: keep the same user agent, travel slowly, reuse after state TTL, reorder or backdate events, flood malformed logs

Trust boundaries:

- IdP logs are trusted for *availability of fields*, not for *truth of network location*. IP, ASN, and geo can be wrong (VPN, CGNAT, mobile). Detections that key off those fields are heuristic.
- Token and session identifiers in logs are treated as sensitive. The detector hashes them in human-readable output by default.
- The SET signing key is a local demo key. Compromise of that key lets an attacker forge revocation recommendations to the demo receiver. Production would keep the key in an HSM or KMS and publish JWKS; that is deferred.
- The receiver trusts SETs only after signature, `typ`, issuer, audience, and required-claim checks. It does not treat a SET as an access token (RFC 8417 §4).

Non-goals for the adversary model: kernel malware on the detector host, compromise of the IdP itself, and TLS interception of a future production push channel.

## Detections and tradeoffs

| ID | Signal | Default posture | Main false-positive source |
| --- | --- | --- | --- |
| TTD-001 | Refresh token presented after it was rotated | Critical; fire on reuse of a retired family member | Lost rotation response: client retries the old refresh token |
| TTD-002 | Same session, new device ID or (ASN and UA) mid-session | High | Browser UA updates; privacy browsers; mobile app WebView changes |
| TTD-003 | Same session, geo speed above threshold | High | VPN connect/disconnect; aircraft Wi-Fi; bad geo on mobile IPs |
| TTD-004 | Same session, two ASNs or distant IPs inside a short window | High | Mobile carrier handoff; CGNAT egress change; split tunnel VPN |
| TTD-005 | Success event after logout/revoke for that session or token | Critical | Clock skew; delayed log delivery; logout event missing |
| TTD-006 | Token issues per client exceed burst threshold | Medium | Legitimate batch jobs; morning login storms; mis-set threshold |

Tunables live in a config struct with documented defaults. Evaluation uses those defaults unless a test overrides them.

RFC 9700 notes that when a rotated refresh token is replayed, the authorization server cannot tell attacker from legitimate client. This detector takes the same stance: reuse is treated as compromise of the family, and the emitted CAEP event recommends session revocation. A short reuse grace window is a tunable for the lost-response retry case; the default is strict (no grace) because a grace window is also an evasion window.

Impossible travel and concurrent-network detections ignore events tagged only by IP equality. CGNAT means many users share an address; the same IP is weak evidence of the same device. Divergent ASN is stronger, and still imperfect on mobile networks. The README will report measured false positives on the synthetic set and explain these tradeoffs without claiming production-grade geo fidelity.

## State and memory

Per tracked session: last success time, last geo, last ASN, last UA, last device, revoke/logout time, recent network observations inside the concurrency window.

Per refresh-token family: current token ID, retired token IDs (bounded ring), last refresh time.

Per client: timestamps of recent token mints inside the burst window (bounded slice).

Bounds:

- `session_ttl`, `family_ttl`, `client_ttl`
- `max_sessions`, `max_families`, `max_clients`
- `reorder_buffer_max`, `reorder_lateness`
- `max_retired_tokens_per_family`
- `max_mint_timestamps_per_client`

When a cap is hit, the oldest entry is evicted and a counter increments. Eviction can cause false negatives (state gone before reuse). That is preferred to unbounded memory. The counter is visible in run stats.

## Shared Signals output

On detection the engine builds a SET:

- JOSE header: `alg=ES256`, `typ=secevent+jwt`, `kid`
- Claims: `iss`, `iat`, `jti`, `aud`, `events`, `sub_id`, optional `txn`
- CAEP event: `session-revoked` for session/token theft detections; `token-claims-change` when the recommended response is to step up or rewrite claims rather than kill the session (minting burst defaults to this, with a tunable to revoke instead)

The demo receiver listens on localhost, verifies the signature with the demo public key, checks `typ`, `iss`, `aud`, `events`, and `jti` replay, then prints the decoded event. Push is HTTP to that receiver. No JWKS HTTP endpoint in v1; the receiver loads the public key from a file.

## Evaluation

The generator writes logs plus a labels file: attack ID, detection ID expected, session or family ID, time range.

Matching rule: a detection is a true positive if its ID and subject (session, family, or client) match a label and its timestamp falls inside the labeled window plus a small slack. Unmatched detections are false positives. Unmatched labels are false negatives.

`make eval` prints per-detection and overall precision and recall. The README quotes those numbers from a recorded run, not from a target.

The synthetic mix includes benign mobile, VPN, and CGNAT sessions so precision is not measured on a cartoon dataset.

## Negative and security tests

- Malformed JSON, truncated lines, wrong types, missing required fields
- Timestamps far in the future or past (clock skew)
- Out-of-order session_end before session_use, refresh before issue
- Evasion: reuse after family TTL, UA cloned from the victim, travel just under the speed threshold, burst split across the window boundary, duplicate event IDs
- SET verification failures: wrong key, `alg=none`, wrong `typ`, wrong audience, replayed `jti`
- Receiver refuses oversized bodies

## Milestones

1. **Plan** — this document, committed on its own.
2. **Schema, adapters, synth** — normalized events, Okta and Entra adapters, generator with labels.
3. **Engine** — six detections, bounded state, batch and stream.
4. **SSF** — SET sign/verify, CAEP mapping, local receiver.
5. **Eval and demo** — precision/recall, `make demo` offline end to end.
6. **Hardening** — negative tests, linters, CI with pinned actions, Dockerfile, docs, adversarial self-review.

## Key design tradeoffs

- **Heuristic network signals vs. cryptographic token signals.** Refresh reuse and use-after-revoke can be high confidence when the IdP logs token IDs and rotation. Geo and ASN detections cannot. Severity and default enablement reflect that.
- **Strict reuse vs. retry grace.** Strict reuse catches theft and also flags lost responses. Grace reduces that false positive and gives an attacker a replay window. Default is strict; grace is a tunable.
- **Bounded memory vs. completeness.** Caps and TTLs make the process safe to run on a stream. They also create false negatives after eviction. Stats expose eviction counts.
- **Reorder buffer vs. latency.** Waiting for late events reduces false use-after-revoke. The wait is bounded; events later than the lateness window are processed immediately and may be wrong.
- **Zero live IdP integration.** The portfolio piece stays offline and synthetic. Adapter shapes follow public Okta System Log and Entra sign-in field names so a later connector is a thin I/O layer, not a rewrite.
- **Demo keys on disk.** Convenient for `make demo`. Documented as unfit for production.

## Quality bar

- Idiomatic Go, `gofmt`, `golangci-lint` with warnings treated as failures
- Unit tests (table-driven) and integration tests, including negative security tests
- Coverage reported from `go test -cover`
- GitHub Actions: least-privilege `permissions`, every action pinned by full commit SHA, dependency vulnerability scan, Dependabot
- Docs claim only what the demo and tests actually do

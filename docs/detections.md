# Detections

Each rule has an ID, severity, description, rationale, and tunables. Defaults are the values used by `make eval`.

## TTD-001 refresh token reuse after rotation

- Severity: critical
- Tunable: `reuse_grace` (default `0`)
- Fires when a refresh token is presented after it was rotated out of its family.
- Rationale: RFC 9700 treats reuse of a rotated refresh token as evidence of theft. The detector cannot tell attacker from legitimate client, so the family is treated as compromised.
- Tradeoff: a client that retries the previous refresh token after a lost response looks the same as theft. A grace window reduces that false positive and gives an attacker a replay window. The default is strict.

## TTD-002 session replay from a new device

- Severity: high
- Tunable: `replay_require_device_change` (default `false`)
- Fires when an established session is used from a new `device_id`, or from a new ASN and user agent together.
- ASN-only or user-agent-only changes do not fire. Mobile handoff and browser updates are common.

## TTD-003 impossible travel within one session

- Severity: high
- Tunables: `max_speed_kmh` (default `900`), `min_travel_km` (default `500`)
- Fires when two geo-located successes in one session imply speed above the threshold over at least the minimum distance.
- VPN egress and bad mobile geolocation produce the same pattern.

## TTD-004 concurrent use from divergent networks

- Severity: high
- Tunable: `concurrency_window` (default `3m`)
- Fires when one session is seen on two ASNs inside the window.
- Mobile carrier handoff and VPN connect/disconnect are the main false-positive sources. CGNAT sharing of one IP across users does not fire this rule, because the rule is per session.

## TTD-005 use after logout or revocation

- Severity: critical
- Tunable: `revoke_skew` (default `2m`)
- Fires on a successful session or token use after logout, session end, or revocation, once the skew window has passed.
- Clock skew and delayed log delivery can hide or invent this signal. Batch mode sorts by timestamp. Stream mode uses a bounded reorder buffer.

## TTD-006 token minting burst per client

- Severity: medium
- Tunables: `burst_count` (default `25`), `burst_window` (default `30s`)
- Fires once when a client exceeds the burst threshold.
- Legitimate batch jobs and morning login storms can look the same.

## Memory bounds

State is held in process memory with TTLs and caps (`max_sessions`, `max_families`, `max_clients`, retired-token ring, mint timestamp ring, observation ring). Eviction prefers bounded memory over completeness and can cause false negatives. Eviction counts are printed at the end of a run.

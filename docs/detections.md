# Detections

Defaults below are what `make eval` uses.

## TTD-001 refresh reuse after rotation

Critical. Tunable: `reuse_grace` (default 0).

Fires when a refresh token shows up after it was rotated out of its family. RFC 9700 treats that as a copied token. The detector cannot tell attacker from legitimate client, so the family is compromised.

A client that retries the old token after a lost response looks the same. A grace window hides that retry and also gives an attacker time to replay. Default is strict.

## TTD-002 session replay

High. Tunable: `replay_require_device_change` (default false).

Fires when an established session is used from a new `device_id`, or from a new ASN and user agent together. ASN-only or UA-only changes do not fire.

## TTD-003 impossible travel

High. Tunables: `max_speed_kmh` (900), `min_travel_km` (500).

Two geo-located successes in one session imply speed above the threshold over at least the minimum distance. VPN egress and bad mobile geo look the same.

## TTD-004 concurrent divergent networks

High. Tunable: `concurrency_window` (3m).

One session seen on two ASNs inside the window. Mobile handoff and VPN connect/disconnect are the usual false positives. Shared CGNAT addresses across users do not fire this rule.

## TTD-005 use after revocation

Critical. Tunable: `revoke_skew` (2m).

Successful use after logout, session end, or revocation, once the skew window has passed. Batch sorts by timestamp. Stream uses a bounded reorder buffer.

## TTD-006 minting burst

Medium. Tunables: `burst_count` (25), `burst_window` (30s).

Fires once when a client exceeds the threshold. Batch jobs and morning login storms can look the same.

## Memory

`--state` stores session baselines and refresh-token families in SQLite. Without it, state is process memory. TTLs and caps still apply. Eviction can cause a miss. Eviction counts print at the end of a run.

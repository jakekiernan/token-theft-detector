# Normalized event schema

Adapters convert Okta System Log-style JSON and Entra sign-in-style JSON into this record. The detector never requires raw token secrets.

## Required fields

| Field | Meaning |
| --- | --- |
| `event_id` | Unique ID within the feed |
| `timestamp` | RFC 3339 UTC |
| `source` | `okta`, `entra`, or `normalized` |
| `event_type` | `session_start`, `session_end`, `session_use`, `token_issue`, `token_refresh`, `token_use`, `token_revoke`, `logout` |
| `outcome` | `success` or `failure` |
| `actor_id` | User identifier |
| `client_id` | OAuth client or application |

## Optional fields used by detections

`session_id`, `token_id`, `token_family_id`, `refresh_token_id`, `parent_refresh_token_id`, `ip`, `asn`, `user_agent`, `device_id`, `lat`, `lon`, `city`, `country`, `network_tags`.

`network_tags` are synthetic hints (`vpn`, `mobile`, `cgnat`). Detections do not trust them.

## Adapter notes

Okta System Log events are mapped from public field names (`uuid`, `published`, `eventType`, `actor`, `client`, `authenticationContext.externalSessionId`, `securityContext.asNumber`). Refresh-token lineage is read from `debugContext.debugData` keys `refreshTokenId`, `parentRefreshTokenId`, `tokenFamilyId`, and `deviceId`. Production tenants differ in which debug fields they emit.

Entra sign-in records are mapped from Graph field names (`id`, `createdDateTime`, `userId`, `appId`, `ipAddress`, `deviceDetail`, `location`, `autonomousSystemNumber`, `incomingTokenType`). Public sign-in logs do not always include refresh-token family lineage. The adapter reads optional `refreshTokenId`, `parentRefreshTokenId`, `tokenFamilyId`, `sessionId`, and `eventType` when present. Without lineage fields, TTD-001 cannot fire.

Malformed lines are counted and skipped. The feed continues.

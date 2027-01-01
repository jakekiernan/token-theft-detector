# Event schema

Adapters map Okta System Log-style JSON and Entra sign-in-style JSON onto this record. Raw token secrets are not required.

## Required

| Field | Meaning |
| --- | --- |
| `event_id` | Unique in the feed |
| `timestamp` | RFC 3339 UTC |
| `source` | `okta`, `entra`, or `normalized` |
| `event_type` | `session_start`, `session_end`, `session_use`, `token_issue`, `token_refresh`, `token_use`, `token_revoke`, `logout` |
| `outcome` | `success` or `failure` |
| `actor_id` | User |
| `client_id` | OAuth client or application |

## Optional

`session_id`, `token_id`, `token_family_id`, `refresh_token_id`, `parent_refresh_token_id`, `ip`, `asn`, `user_agent`, `device_id`, `lat`, `lon`, `city`, `country`, `network_tags`.

`network_tags` (`vpn`, `mobile`, `cgnat`) are synthetic. Detections ignore them.

## Adapters

Okta: `uuid`, `published`, `eventType`, `actor`, `client`, `authenticationContext.externalSessionId`, `securityContext.asNumber`. Lineage comes from `debugContext.debugData` (`refreshTokenId`, `parentRefreshTokenId`, `tokenFamilyId`, `deviceId`). Real tenants differ in which debug fields they emit.

Entra: Graph sign-in fields (`id`, `createdDateTime`, `userId`, `appId`, `ipAddress`, `deviceDetail`, `location`, `autonomousSystemNumber`, `incomingTokenType`). Public sign-in records often omit refresh-token family lineage. The adapter reads `refreshTokenId`, `parentRefreshTokenId`, `tokenFamilyId`, `sessionId`, and `eventType` when present. Without lineage, TTD-001 cannot fire.

Bad lines are counted and skipped.

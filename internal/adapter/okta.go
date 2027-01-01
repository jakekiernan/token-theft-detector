package adapter

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

// oktaLog is a subset of the public Okta System Log event shape.
// Token lineage is read from debugContext.debugData when present. Production
// Okta tenants differ in which debug fields they emit; the synthetic generator
// writes refreshTokenId, parentRefreshTokenId, tokenFamilyId, and sessionId.
type oktaLog struct {
	UUID      string `json:"uuid"`
	Published string `json:"published"`
	EventType string `json:"eventType"`
	Actor     struct {
		ID          string `json:"id"`
		AlternateID string `json:"alternateId"`
		Type        string `json:"type"`
	} `json:"actor"`
	Client struct {
		IPAddress string `json:"ipAddress"`
		UserAgent struct {
			RawUserAgent string `json:"rawUserAgent"`
		} `json:"userAgent"`
		GeographicalContext struct {
			City        string `json:"city"`
			Country     string `json:"country"`
			Geolocation struct {
				Lat *float64 `json:"lat"`
				Lon *float64 `json:"lon"`
			} `json:"geolocation"`
		} `json:"geographicalContext"`
		Device string `json:"device"`
	} `json:"client"`
	AuthenticationContext struct {
		ExternalSessionID string `json:"externalSessionId"`
	} `json:"authenticationContext"`
	Outcome struct {
		Result string `json:"result"`
	} `json:"outcome"`
	SecurityContext struct {
		AsNumber json.Number `json:"asNumber"`
	} `json:"securityContext"`
	DebugContext struct {
		DebugData map[string]string `json:"debugData"`
	} `json:"debugContext"`
	Target []struct {
		ID          string `json:"id"`
		Type        string `json:"type"`
		AlternateID string `json:"alternateId"`
	} `json:"target"`
}

func parseOkta(line []byte) (schema.Event, error) {
	var raw oktaLog
	if err := json.Unmarshal(line, &raw); err != nil {
		return schema.Event{}, fmt.Errorf("okta decode: %w", err)
	}
	ts, err := parseTime(raw.Published)
	if err != nil {
		return schema.Event{}, fmt.Errorf("okta published: %w", err)
	}
	eventType, ok := mapOktaEventType(raw.EventType, raw.DebugContext.DebugData)
	if !ok {
		return schema.Event{}, fmt.Errorf("unsupported okta eventType %q", raw.EventType)
	}
	actor := raw.Actor.ID
	if actor == "" {
		actor = raw.Actor.AlternateID
	}
	clientID := debug(raw.DebugContext.DebugData, "clientId")
	if clientID == "" {
		for _, t := range raw.Target {
			if strings.EqualFold(t.Type, "AppInstance") || strings.EqualFold(t.Type, "App") {
				clientID = t.ID
				if clientID == "" {
					clientID = t.AlternateID
				}
				break
			}
		}
	}
	if clientID == "" {
		clientID = "unknown-client"
	}
	sessionID := raw.AuthenticationContext.ExternalSessionID
	if sessionID == "" {
		sessionID = debug(raw.DebugContext.DebugData, "sessionId")
	}
	asn := 0
	if raw.SecurityContext.AsNumber != "" {
		n, err := strconv.Atoi(raw.SecurityContext.AsNumber.String())
		if err == nil {
			asn = n
		}
	}
	outcome := schema.OutcomeFailure
	if strings.EqualFold(raw.Outcome.Result, "SUCCESS") {
		outcome = schema.OutcomeSuccess
	}
	ev := schema.Event{
		EventID:              raw.UUID,
		Timestamp:            ts,
		Source:               schema.SourceOkta,
		EventType:            eventType,
		Outcome:              outcome,
		ActorID:              actor,
		ClientID:             clientID,
		SessionID:            sessionID,
		TokenID:              debug(raw.DebugContext.DebugData, "tokenId"),
		TokenFamilyID:        debug(raw.DebugContext.DebugData, "tokenFamilyId"),
		RefreshTokenID:       debug(raw.DebugContext.DebugData, "refreshTokenId"),
		ParentRefreshTokenID: debug(raw.DebugContext.DebugData, "parentRefreshTokenId"),
		IP:                   raw.Client.IPAddress,
		ASN:                  asn,
		UserAgent:            raw.Client.UserAgent.RawUserAgent,
		DeviceID:             debug(raw.DebugContext.DebugData, "deviceId"),
		Lat:                  raw.Client.GeographicalContext.Geolocation.Lat,
		Lon:                  raw.Client.GeographicalContext.Geolocation.Lon,
		City:                 raw.Client.GeographicalContext.City,
		Country:              raw.Client.GeographicalContext.Country,
	}
	if ev.DeviceID == "" {
		ev.DeviceID = raw.Client.Device
	}
	if tags := debug(raw.DebugContext.DebugData, "networkTags"); tags != "" {
		ev.NetworkTags = splitTags(tags)
	}
	return ev, nil
}

func mapOktaEventType(eventType string, debugData map[string]string) (schema.EventType, bool) {
	switch eventType {
	case "user.session.start":
		return schema.EventSessionStart, true
	case "user.session.end":
		return schema.EventSessionEnd, true
	case "user.authentication.sso", "policy.evaluate_sign_on", "user.authentication.auth_via_mfa":
		return schema.EventSessionUse, true
	case "app.oauth2.token.grant.access_token", "app.oauth2.token.grant.id_token":
		return schema.EventTokenIssue, true
	case "app.oauth2.token.grant.refresh_token":
		return schema.EventTokenRefresh, true
	case "app.oauth2.as.token.revoke":
		return schema.EventTokenRevoke, true
	case "user.authentication.slo", "user.session.clear":
		return schema.EventLogout, true
	case "app.oauth2.token.grant":
		if strings.EqualFold(debug(debugData, "grantType"), "refresh_token") {
			return schema.EventTokenRefresh, true
		}
		return schema.EventTokenIssue, true
	default:
		return "", false
	}
}

func debug(m map[string]string, key string) string {
	if m == nil {
		return ""
	}
	return m[key]
}

func parseTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, fmt.Errorf("missing timestamp")
	}
	if ts, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return ts.UTC(), nil
	}
	ts, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, err
	}
	return ts.UTC(), nil
}

func splitTags(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

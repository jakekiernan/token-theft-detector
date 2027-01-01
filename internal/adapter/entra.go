package adapter

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

// entraSignIn is a subset of the Microsoft Graph sign-in resource.
// Public Entra sign-in records do not always include refresh-token family
// lineage. The adapter reads optional refreshTokenId, parentRefreshTokenId,
// tokenFamilyId, sessionId, and eventType when the generator (or a future
// enrichment step) supplies them.
type entraSignIn struct {
	ID                     string `json:"id"`
	CreatedDateTime        string `json:"createdDateTime"`
	UserPrincipalName      string `json:"userPrincipalName"`
	UserID                 string `json:"userId"`
	AppID                  string `json:"appId"`
	IPAddress              string `json:"ipAddress"`
	UserAgent              string `json:"userAgent"`
	SessionID              string `json:"sessionId"`
	UniqueTokenIdentifier  string `json:"uniqueTokenIdentifier"`
	IncomingTokenType      string `json:"incomingTokenType"`
	IsInteractive          bool   `json:"isInteractive"`
	AutonomousSystemNumber int    `json:"autonomousSystemNumber"`
	RefreshTokenID         string `json:"refreshTokenId"`
	ParentRefreshTokenID   string `json:"parentRefreshTokenId"`
	TokenFamilyID          string `json:"tokenFamilyId"`
	EventType              string `json:"eventType"`
	DeviceDetail           struct {
		DeviceID        string `json:"deviceId"`
		DisplayName     string `json:"displayName"`
		OperatingSystem string `json:"operatingSystem"`
		Browser         string `json:"browser"`
	} `json:"deviceDetail"`
	Location struct {
		City            string `json:"city"`
		CountryOrRegion string `json:"countryOrRegion"`
		GeoCoordinates  struct {
			Latitude  *float64 `json:"latitude"`
			Longitude *float64 `json:"longitude"`
		} `json:"geoCoordinates"`
	} `json:"location"`
	Status struct {
		ErrorCode int `json:"errorCode"`
	} `json:"status"`
	NetworkTags []string `json:"networkTags"`
}

func parseEntra(line []byte) (schema.Event, error) {
	var raw entraSignIn
	if err := json.Unmarshal(line, &raw); err != nil {
		return schema.Event{}, fmt.Errorf("entra decode: %w", err)
	}
	ts, err := parseTime(raw.CreatedDateTime)
	if err != nil {
		return schema.Event{}, fmt.Errorf("entra createdDateTime: %w", err)
	}
	eventType, err := mapEntraEventType(raw)
	if err != nil {
		return schema.Event{}, err
	}
	actor := raw.UserID
	if actor == "" {
		actor = raw.UserPrincipalName
	}
	outcome := schema.OutcomeSuccess
	if raw.Status.ErrorCode != 0 {
		outcome = schema.OutcomeFailure
	}
	ua := raw.UserAgent
	if ua == "" {
		ua = strings.TrimSpace(raw.DeviceDetail.Browser + " " + raw.DeviceDetail.OperatingSystem)
	}
	sessionID := raw.SessionID
	ev := schema.Event{
		EventID:              raw.ID,
		Timestamp:            ts,
		Source:               schema.SourceEntra,
		EventType:            eventType,
		Outcome:              outcome,
		ActorID:              actor,
		ClientID:             raw.AppID,
		SessionID:            sessionID,
		TokenID:              raw.UniqueTokenIdentifier,
		TokenFamilyID:        raw.TokenFamilyID,
		RefreshTokenID:       raw.RefreshTokenID,
		ParentRefreshTokenID: raw.ParentRefreshTokenID,
		IP:                   raw.IPAddress,
		ASN:                  raw.AutonomousSystemNumber,
		UserAgent:            ua,
		DeviceID:             raw.DeviceDetail.DeviceID,
		Lat:                  raw.Location.GeoCoordinates.Latitude,
		Lon:                  raw.Location.GeoCoordinates.Longitude,
		City:                 raw.Location.City,
		Country:              raw.Location.CountryOrRegion,
		NetworkTags:          raw.NetworkTags,
	}
	return ev, nil
}

func mapEntraEventType(raw entraSignIn) (schema.EventType, error) {
	if raw.EventType != "" {
		switch schema.EventType(raw.EventType) {
		case schema.EventSessionStart, schema.EventSessionEnd, schema.EventSessionUse,
			schema.EventTokenIssue, schema.EventTokenRefresh, schema.EventTokenUse,
			schema.EventTokenRevoke, schema.EventLogout:
			return schema.EventType(raw.EventType), nil
		default:
			return "", fmt.Errorf("unsupported entra eventType %q", raw.EventType)
		}
	}
	switch strings.ToLower(raw.IncomingTokenType) {
	case "refreshtoken", "refresh_token":
		return schema.EventTokenRefresh, nil
	case "primaryrefreshtoken":
		return schema.EventSessionUse, nil
	case "none", "":
		if raw.IsInteractive {
			return schema.EventSessionStart, nil
		}
		return schema.EventTokenIssue, nil
	default:
		return schema.EventSessionUse, nil
	}
}

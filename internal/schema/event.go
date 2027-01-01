// Package schema defines the normalized IdP event consumed by the detector.
package schema

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Source identifies which adapter produced the event.
type Source string

const (
	// SourceOkta marks events adapted from Okta System Log-style JSON.
	SourceOkta Source = "okta"
	// SourceEntra marks events adapted from Entra sign-in-style JSON.
	SourceEntra Source = "entra"
	// SourceNormalized marks events already in the canonical schema.
	SourceNormalized Source = "normalized"
)

// EventType is the normalized lifecycle action.
type EventType string

const (
	// EventSessionStart is the first observation of a session.
	EventSessionStart EventType = "session_start"
	// EventSessionEnd is a session termination that is not an explicit logout.
	EventSessionEnd EventType = "session_end"
	// EventSessionUse is a mid-session authentication or SSO event.
	EventSessionUse EventType = "session_use"
	// EventTokenIssue is an initial token grant.
	EventTokenIssue EventType = "token_issue"
	// EventTokenRefresh is a refresh-token grant.
	EventTokenRefresh EventType = "token_refresh"
	// EventTokenUse is presentation of an already issued token.
	EventTokenUse EventType = "token_use"
	// EventTokenRevoke is explicit token revocation.
	EventTokenRevoke EventType = "token_revoke"
	// EventLogout is user or admin logout.
	EventLogout EventType = "logout"
)

// Outcome is the IdP result for the event.
type Outcome string

const (
	// OutcomeSuccess is a successful IdP event.
	OutcomeSuccess Outcome = "success"
	// OutcomeFailure is a failed IdP event.
	OutcomeFailure Outcome = "failure"
)

const (
	maxIDLen    = 256
	maxUALen    = 1024
	maxTagCount = 16
	maxTagLen   = 32
)

// Event is the detector's canonical record. Token secrets are never required;
// identifiers are opaque IDs as they appear in IdP logs.
type Event struct {
	EventID              string    `json:"event_id"`
	Timestamp            time.Time `json:"timestamp"`
	Source               Source    `json:"source"`
	EventType            EventType `json:"event_type"`
	Outcome              Outcome   `json:"outcome"`
	ActorID              string    `json:"actor_id"`
	ClientID             string    `json:"client_id"`
	SessionID            string    `json:"session_id,omitempty"`
	TokenID              string    `json:"token_id,omitempty"`
	TokenFamilyID        string    `json:"token_family_id,omitempty"`
	RefreshTokenID       string    `json:"refresh_token_id,omitempty"`
	ParentRefreshTokenID string    `json:"parent_refresh_token_id,omitempty"`
	IP                   string    `json:"ip,omitempty"`
	ASN                  int       `json:"asn,omitempty"`
	UserAgent            string    `json:"user_agent,omitempty"`
	DeviceID             string    `json:"device_id,omitempty"`
	Lat                  *float64  `json:"lat,omitempty"`
	Lon                  *float64  `json:"lon,omitempty"`
	City                 string    `json:"city,omitempty"`
	Country              string    `json:"country,omitempty"`
	NetworkTags          []string  `json:"network_tags,omitempty"`
}

// HasGeo reports whether both coordinates are present and in range.
func (e Event) HasGeo() bool {
	if e.Lat == nil || e.Lon == nil {
		return false
	}
	return *e.Lat >= -90 && *e.Lat <= 90 && *e.Lon >= -180 && *e.Lon <= 180
}

// Success reports a successful IdP outcome.
func (e Event) Success() bool {
	return e.Outcome == OutcomeSuccess
}

// Validate checks required fields and bounds. It does not interpret detections.
func (e Event) Validate() error {
	if err := checkID("event_id", e.EventID, true); err != nil {
		return err
	}
	if e.Timestamp.IsZero() {
		return fmt.Errorf("timestamp is required")
	}
	switch e.Source {
	case SourceOkta, SourceEntra, SourceNormalized:
	default:
		return fmt.Errorf("unknown source %q", e.Source)
	}
	switch e.EventType {
	case EventSessionStart, EventSessionEnd, EventSessionUse, EventTokenIssue,
		EventTokenRefresh, EventTokenUse, EventTokenRevoke, EventLogout:
	default:
		return fmt.Errorf("unknown event_type %q", e.EventType)
	}
	switch e.Outcome {
	case OutcomeSuccess, OutcomeFailure:
	default:
		return fmt.Errorf("unknown outcome %q", e.Outcome)
	}
	if err := checkID("actor_id", e.ActorID, true); err != nil {
		return err
	}
	if err := checkID("client_id", e.ClientID, true); err != nil {
		return err
	}
	for _, pair := range []struct {
		name string
		val  string
	}{
		{"session_id", e.SessionID},
		{"token_id", e.TokenID},
		{"token_family_id", e.TokenFamilyID},
		{"refresh_token_id", e.RefreshTokenID},
		{"parent_refresh_token_id", e.ParentRefreshTokenID},
		{"device_id", e.DeviceID},
		{"ip", e.IP},
		{"city", e.City},
		{"country", e.Country},
	} {
		if err := checkID(pair.name, pair.val, false); err != nil {
			return err
		}
	}
	if utf8.RuneCountInString(e.UserAgent) > maxUALen {
		return fmt.Errorf("user_agent exceeds %d characters", maxUALen)
	}
	if e.ASN < 0 || e.ASN > 4_294_967_295 {
		return fmt.Errorf("asn out of range")
	}
	if (e.Lat == nil) != (e.Lon == nil) {
		return fmt.Errorf("lat and lon must both be set or both omitted")
	}
	if e.Lat != nil && !e.HasGeo() {
		return fmt.Errorf("lat/lon out of range")
	}
	if len(e.NetworkTags) > maxTagCount {
		return fmt.Errorf("too many network_tags")
	}
	for _, tag := range e.NetworkTags {
		if tag == "" || utf8.RuneCountInString(tag) > maxTagLen {
			return fmt.Errorf("invalid network_tag")
		}
	}
	return nil
}

func checkID(name, val string, required bool) error {
	if val == "" {
		if required {
			return fmt.Errorf("%s is required", name)
		}
		return nil
	}
	if utf8.RuneCountInString(val) > maxIDLen {
		return fmt.Errorf("%s exceeds %d characters", name, maxIDLen)
	}
	if strings.ContainsRune(val, 0) {
		return fmt.Errorf("%s contains NUL", name)
	}
	return nil
}

package ssf

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Subject is an RFC 9493 Subject Identifier, an SSF additional format, or a
// complex subject (SSF 1.0 §3).
type Subject map[string]any

// Subject identifier format names from RFC 9493 and SSF 1.0 §3.5.
const (
	FormatAccount         = "account"
	FormatEmail           = "email"
	FormatIssSub          = "iss_sub"
	FormatOpaque          = "opaque"
	FormatPhoneNumber     = "phone_number"
	FormatDID             = "did"
	FormatURI             = "uri"
	FormatJWTID           = "jwt_id"
	FormatSAMLAssertionID = "saml_assertion_id"
	FormatIPAddresses     = "ip-addresses"
	FormatComplex         = "complex"
)

// ParseSubject decodes and validates a Subject Identifier.
func ParseSubject(raw json.RawMessage) (Subject, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("subject is required")
	}
	var sub Subject
	if err := json.Unmarshal(raw, &sub); err != nil {
		return nil, fmt.Errorf("subject json: %w", err)
	}
	if err := sub.Validate(); err != nil {
		return nil, err
	}
	return sub, nil
}

// Validate checks RFC 9493 and SSF 1.0 subject identifier rules.
func (s Subject) Validate() error {
	if s == nil {
		return fmt.Errorf("subject is required")
	}
	format, _ := s["format"].(string)
	if format == "" {
		return fmt.Errorf("subject format is required")
	}
	switch format {
	case FormatAccount:
		return requireURI(s, "uri", "acct:")
	case FormatEmail:
		email, err := requireString(s, "email")
		if err != nil {
			return err
		}
		if !strings.Contains(email, "@") {
			return fmt.Errorf("email subject is not an addr-spec")
		}
		return extraKeys(s, "format", "email")
	case FormatIssSub:
		if _, err := requireString(s, "iss"); err != nil {
			return err
		}
		if _, err := requireString(s, "sub"); err != nil {
			return err
		}
		return extraKeys(s, "format", "iss", "sub")
	case FormatOpaque:
		if _, err := requireString(s, "id"); err != nil {
			return err
		}
		return extraKeys(s, "format", "id")
	case FormatPhoneNumber:
		phone, err := requireString(s, "phone_number")
		if err != nil {
			return err
		}
		if !strings.HasPrefix(phone, "+") {
			return fmt.Errorf("phone_number must be E.164")
		}
		return extraKeys(s, "format", "phone_number")
	case FormatDID:
		did, err := requireString(s, "url")
		if err != nil {
			return err
		}
		if !strings.HasPrefix(did, "did:") {
			return fmt.Errorf("did url must start with did")
		}
		return extraKeys(s, "format", "url")
	case FormatURI:
		return requireURI(s, "uri", "")
	case FormatJWTID:
		if _, err := requireString(s, "iss"); err != nil {
			return err
		}
		if _, err := requireString(s, "jti"); err != nil {
			return err
		}
		return extraKeys(s, "format", "iss", "jti")
	case FormatSAMLAssertionID:
		if _, err := requireString(s, "issuer"); err != nil {
			return err
		}
		if _, err := requireString(s, "assertion_id"); err != nil {
			return err
		}
		return extraKeys(s, "format", "issuer", "assertion_id")
	case FormatIPAddresses:
		raw, ok := s["ip-addresses"]
		if !ok {
			return fmt.Errorf("ip-addresses is required")
		}
		list, ok := raw.([]any)
		if !ok || len(list) == 0 {
			return fmt.Errorf("ip-addresses must be a non-empty array")
		}
		for _, item := range list {
			addr, ok := item.(string)
			if !ok || net.ParseIP(addr) == nil {
				return fmt.Errorf("invalid ip address")
			}
		}
		return extraKeys(s, "format", "ip-addresses")
	case FormatComplex:
		members := 0
		for k, v := range s {
			if k == "format" {
				continue
			}
			nested, err := nestedSubject(v)
			if err != nil {
				return fmt.Errorf("complex member %s: %w", k, err)
			}
			if nested["format"] == FormatComplex {
				return fmt.Errorf("complex member %s cannot be complex", k)
			}
			if err := nested.Validate(); err != nil {
				return fmt.Errorf("complex member %s: %w", k, err)
			}
			members++
		}
		if members == 0 {
			return fmt.Errorf("complex subject needs at least one member")
		}
		return nil
	default:
		return fmt.Errorf("unsupported subject format %q", format)
	}
}

// Equal reports whether two simple subjects are identical. Complex matching
// uses Match, not Equal.
func (s Subject) Equal(other Subject) bool {
	a, err1 := json.Marshal(s)
	b, err2 := json.Marshal(other)
	return err1 == nil && err2 == nil && string(a) == string(b)
}

// Match applies SSF 1.0 §8.1.3.1. Simple subjects match only when identical.
// Complex subjects match when every overlapping member is identical; a missing
// member is a wildcard.
func Match(a, b Subject) bool {
	if a == nil || b == nil {
		return false
	}
	af, _ := a["format"].(string)
	bf, _ := b["format"].(string)
	if af != FormatComplex && bf != FormatComplex {
		return a.Equal(b)
	}
	if af != FormatComplex || bf != FormatComplex {
		return false
	}
	keys := map[string]struct{}{}
	for k := range a {
		if k != "format" {
			keys[k] = struct{}{}
		}
	}
	for k := range b {
		if k != "format" {
			keys[k] = struct{}{}
		}
	}
	for k := range keys {
		av, aok := a[k]
		bv, bok := b[k]
		if !aok || !bok {
			continue
		}
		as, err1 := nestedSubject(av)
		bs, err2 := nestedSubject(bv)
		if err1 != nil || err2 != nil || !as.Equal(bs) {
			return false
		}
	}
	return true
}

// DetectionSubject builds a complex subject for a detection: user as iss_sub
// and, when present, session or application as opaque ids.
func DetectionSubject(issuer, actor, session, client string) Subject {
	sub := Subject{
		"format": FormatComplex,
		"user": map[string]any{
			"format": FormatIssSub,
			"iss":    issuer,
			"sub":    actor,
		},
	}
	if session != "" {
		sub["session"] = map[string]any{"format": FormatOpaque, "id": session}
	}
	if client != "" {
		sub["application"] = map[string]any{"format": FormatOpaque, "id": client}
	}
	return sub
}

func nestedSubject(v any) (Subject, error) {
	switch t := v.(type) {
	case map[string]any:
		return Subject(t), nil
	case Subject:
		return t, nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		var sub Subject
		if err := json.Unmarshal(raw, &sub); err != nil {
			return nil, err
		}
		return sub, nil
	}
}

func requireString(s Subject, key string) (string, error) {
	v, ok := s[key]
	if !ok {
		return "", fmt.Errorf("%s is required", key)
	}
	str, ok := v.(string)
	if !ok || str == "" {
		return "", fmt.Errorf("%s must be a non-empty string", key)
	}
	return str, nil
}

func requireURI(s Subject, key, prefix string) error {
	raw, err := requireString(s, key)
	if err != nil {
		return err
	}
	if prefix != "" && !strings.HasPrefix(raw, prefix) {
		return fmt.Errorf("%s must start with %s", key, prefix)
	}
	if _, err := url.Parse(raw); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	allowed := []string{"format", key}
	return extraKeys(s, allowed...)
}

func extraKeys(s Subject, allowed ...string) error {
	ok := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		ok[k] = struct{}{}
	}
	for k := range s {
		if _, exists := ok[k]; !exists {
			return fmt.Errorf("unexpected subject member %q", k)
		}
	}
	return nil
}

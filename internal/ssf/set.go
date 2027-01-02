package ssf

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/detect"
)

const (
	// TypeSET is the RFC 8417 §2.3 explicit type. Receivers reject other typ values
	// so a SET cannot be confused with an access token (RFC 8417 §4).
	TypeSET = "secevent+jwt"
)

// CAEP 1.0 event type URIs.
const (
	EventSessionRevoked    = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	EventTokenClaimsChange = "https://schemas.openid.net/secevent/caep/event-type/token-claims-change" //nolint:gosec // public CAEP URI
)

// TransmitterConfig identifies this detector as a SET issuer.
type TransmitterConfig struct {
	Issuer   string
	Audience string
	KID      string
	Key      *ecdsa.PrivateKey
	Now      func() time.Time
}

// ReceiverConfig is used to verify inbound SETs.
type ReceiverConfig struct {
	Issuer   string
	Audience string
	Key      *ecdsa.PublicKey
	Now      func() time.Time
	MaxSkew  time.Duration
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

// SSF 1.0 control event type URIs.
const (
	EventVerification  = "https://schemas.openid.net/secevent/ssf/event-type/verification"
	EventStreamUpdated = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated"
)

// Claims is the SET envelope plus CAEP events.
type Claims struct {
	Issuer    string                     `json:"iss"`
	IssuedAt  int64                      `json:"iat"`
	JWTID     string                     `json:"jti"`
	Audience  string                     `json:"aud"`
	SubjectID json.RawMessage            `json:"sub_id"`
	Events    map[string]json.RawMessage `json:"events"`
	Txn       string                     `json:"txn,omitempty"`
	Detection map[string]string          `json:"https://github.com/jakekiernan/token-theft-detector/detection,omitempty"`
}

// SignDetection builds a CAEP SET for one detection and signs it ES256.
func SignDetection(cfg TransmitterConfig, d detect.Detection) (string, error) {
	if cfg.Key == nil {
		return "", fmt.Errorf("signing key is required")
	}
	if cfg.Issuer == "" || cfg.Audience == "" {
		return "", fmt.Errorf("issuer and audience are required")
	}
	now := time.Now().UTC()
	if cfg.Now != nil {
		now = cfg.Now().UTC()
	}
	jti, err := randomID()
	if err != nil {
		return "", err
	}
	eventURI, payload, err := caepPayload(d)
	if err != nil {
		return "", err
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sub, err := json.Marshal(DetectionSubject(cfg.Issuer, d.ActorID, d.SessionID, d.ClientID))
	if err != nil {
		return "", err
	}
	claims := Claims{
		Issuer:    cfg.Issuer,
		IssuedAt:  now.Unix(),
		JWTID:     jti,
		Audience:  cfg.Audience,
		SubjectID: sub,
		Events:    map[string]json.RawMessage{eventURI: rawPayload},
		Txn:       d.EventID,
		Detection: map[string]string{
			"rule_id":      d.RuleID,
			"severity":     string(d.Severity),
			"subject_type": d.SubjectType,
			"summary":      d.Summary,
		},
	}
	return sign(cfg, claims)
}

func caepPayload(d detect.Detection) (string, map[string]any, error) {
	reason := map[string]string{"en": d.Summary}
	base := map[string]any{
		"event_timestamp":   d.Timestamp.Unix(),
		"initiating_entity": "policy",
		"reason_admin":      reason,
		"reason_user":       map[string]string{"en": "A security policy ended or re-evaluated this session."},
	}
	switch d.RuleID {
	case detect.IDMintBurst:
		base["claims"] = map[string]string{"risk": "token_mint_burst"}
		return EventTokenClaimsChange, base, nil
	case detect.IDRefreshReuse, detect.IDSessionReplay, detect.IDImpossibleTravel, detect.IDConcurrentNet, detect.IDUseAfterRevoke:
		return EventSessionRevoked, base, nil
	default:
		return "", nil, fmt.Errorf("no CAEP mapping for %s", d.RuleID)
	}
}

// SignClaims signs an arbitrary SSF SET. Used for verification and stream-updated events.
func SignClaims(cfg TransmitterConfig, claims Claims) (string, error) {
	if cfg.Key == nil {
		return "", fmt.Errorf("signing key is required")
	}
	if claims.Issuer == "" {
		claims.Issuer = cfg.Issuer
	}
	if claims.Audience == "" {
		claims.Audience = cfg.Audience
	}
	if claims.IssuedAt == 0 {
		now := time.Now().UTC()
		if cfg.Now != nil {
			now = cfg.Now().UTC()
		}
		claims.IssuedAt = now.Unix()
	}
	if claims.JWTID == "" {
		jti, err := randomID()
		if err != nil {
			return "", err
		}
		claims.JWTID = jti
	}
	return sign(cfg, claims)
}

func sign(cfg TransmitterConfig, claims Claims) (string, error) {
	header := jwtHeader{Alg: "ES256", Typ: TypeSET, Kid: cfg.KID}
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := b64(hb) + "." + b64(pb)
	sum := sha256.Sum256([]byte(signingInput))
	asn1Sig, err := ecdsa.SignASN1(rand.Reader, cfg.Key, sum[:])
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	sig, err := asn1ToP1363(asn1Sig)
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64(sig), nil
}

func asn1ToP1363(asn1Sig []byte) ([]byte, error) {
	var parsed struct {
		R, S *big.Int
	}
	if _, err := asn1.Unmarshal(asn1Sig, &parsed); err != nil {
		return nil, fmt.Errorf("ecdsa signature: %w", err)
	}
	if parsed.R == nil || parsed.S == nil {
		return nil, fmt.Errorf("ecdsa signature missing r or s")
	}
	sig := make([]byte, 64)
	parsed.R.FillBytes(sig[:32])
	parsed.S.FillBytes(sig[32:])
	return sig, nil
}

// Verify checks alg, typ, signature, and the RFC 8417 required claims.
func Verify(token string, cfg ReceiverConfig) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, fmt.Errorf("SET is not a compact JWT")
	}
	hb, err := b64decode(parts[0])
	if err != nil {
		return Claims{}, fmt.Errorf("header: %w", err)
	}
	var header jwtHeader
	if err := json.Unmarshal(hb, &header); err != nil {
		return Claims{}, fmt.Errorf("header json: %w", err)
	}
	if header.Alg != "ES256" {
		return Claims{}, fmt.Errorf("rejected alg %q", header.Alg)
	}
	if header.Typ != TypeSET {
		return Claims{}, fmt.Errorf("rejected typ %q", header.Typ)
	}
	if cfg.Key == nil {
		return Claims{}, fmt.Errorf("verification key is required")
	}
	sig, err := b64decode(parts[2])
	if err != nil {
		return Claims{}, fmt.Errorf("signature: %w", err)
	}
	if len(sig) != 64 {
		return Claims{}, fmt.Errorf("invalid ES256 signature length")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(cfg.Key, sum[:], r, s) {
		return Claims{}, fmt.Errorf("invalid signature")
	}
	pb, err := b64decode(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("payload: %w", err)
	}
	var claims Claims
	if err := json.Unmarshal(pb, &claims); err != nil {
		return Claims{}, fmt.Errorf("payload json: %w", err)
	}
	if claims.Issuer == "" || claims.JWTID == "" || claims.IssuedAt == 0 {
		return Claims{}, fmt.Errorf("missing required SET claims")
	}
	if len(claims.Events) == 0 {
		return Claims{}, fmt.Errorf("events claim is required")
	}
	if len(claims.SubjectID) == 0 {
		return Claims{}, fmt.Errorf("sub_id is required")
	}
	if _, err := ParseSubject(claims.SubjectID); err != nil {
		return Claims{}, fmt.Errorf("sub_id: %w", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(pb, &raw); err != nil {
		return Claims{}, fmt.Errorf("payload json: %w", err)
	}
	// SSF 1.0 §4.1.2 and §4.1.7: sub and exp would make a SET look like an access token.
	if _, ok := raw["sub"]; ok {
		return Claims{}, fmt.Errorf("sub claim is forbidden")
	}
	if _, ok := raw["exp"]; ok {
		return Claims{}, fmt.Errorf("exp claim is forbidden")
	}
	if cfg.Issuer != "" && claims.Issuer != cfg.Issuer {
		return Claims{}, fmt.Errorf("issuer mismatch")
	}
	if cfg.Audience != "" && claims.Audience != cfg.Audience {
		return Claims{}, fmt.Errorf("audience mismatch")
	}
	now := time.Now().UTC()
	if cfg.Now != nil {
		now = cfg.Now().UTC()
	}
	skew := cfg.MaxSkew
	if skew <= 0 {
		skew = 5 * time.Minute
	}
	iat := time.Unix(claims.IssuedAt, 0).UTC()
	if iat.After(now.Add(skew)) {
		return Claims{}, fmt.Errorf("iat too far in the future")
	}
	return claims, nil
}

func b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func b64decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

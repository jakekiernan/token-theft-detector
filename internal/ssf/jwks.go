package ssf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// JWK is a P-256 public key in RFC 7517 form.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
}

// JWKS is a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// PublicJWK encodes an ECDSA P-256 public key.
func PublicJWK(pub *ecdsa.PublicKey, kid string) (JWK, error) {
	if pub == nil {
		return JWK{}, fmt.Errorf("public key is required")
	}
	raw, err := pub.Bytes()
	if err != nil {
		return JWK{}, err
	}
	if len(raw) != 65 || raw[0] != 0x04 {
		return JWK{}, fmt.Errorf("only uncompressed P-256 keys are published")
	}
	return JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   b64(raw[1:33]),
		Y:   b64(raw[33:65]),
		Kid: kid,
		Use: "sig",
		Alg: "ES256",
	}, nil
}

// ParseJWK rebuilds a P-256 public key.
func ParseJWK(k JWK) (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported jwk")
	}
	xb, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, fmt.Errorf("jwk x: %w", err)
	}
	yb, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, fmt.Errorf("jwk y: %w", err)
	}
	if len(xb) == 0 || len(yb) == 0 || len(xb) > 32 || len(yb) > 32 {
		return nil, fmt.Errorf("invalid jwk coordinate length")
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	copy(raw[1+32-len(xb):33], xb)
	copy(raw[33+32-len(yb):], yb)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}

func marshalJWKS(pub *ecdsa.PublicKey, kid string) ([]byte, error) {
	jwk, err := PublicJWK(pub, kid)
	if err != nil {
		return nil, err
	}
	return json.Marshal(JWKS{Keys: []JWK{jwk}})
}

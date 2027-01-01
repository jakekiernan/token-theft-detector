// Package redact hashes session and token identifiers before they hit stdout.
package redact

import (
	"crypto/sha256"
	"encoding/hex"
)

// ID returns a short SHA-256 prefix. Empty input stays empty.
func ID(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:6])
}

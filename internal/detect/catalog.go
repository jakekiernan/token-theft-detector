// Package detect runs the six theft rules against a time-ordered event stream.
package detect

// Severity ranks operational urgency.
type Severity string

// Rule severities.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
)

// Rule is the public description of one detection.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Rationale   string   `json:"rationale"`
	Tunables    []string `json:"tunables"`
}

// Detection IDs. See docs/detections.md.
const (
	IDRefreshReuse     = "TTD-001"
	IDSessionReplay    = "TTD-002"
	IDImpossibleTravel = "TTD-003"
	IDConcurrentNet    = "TTD-004"
	IDUseAfterRevoke   = "TTD-005"
	IDMintBurst        = "TTD-006"
)

// Catalog returns the six detections.
func Catalog() []Rule {
	return []Rule{
		{
			ID:          IDRefreshReuse,
			Name:        "refresh_token_reuse_after_rotation",
			Severity:    SeverityCritical,
			Description: "A refresh token was presented after it had already been rotated out of its family.",
			Rationale:   "RFC 9700 (OAuth 2.0 Security Best Current Practice) treats reuse of a rotated refresh token as evidence that the token was copied. The authorization server cannot tell attacker from legitimate client, so the family is treated as compromised.",
			Tunables:    []string{"reuse_grace"},
		},
		{
			ID:          IDSessionReplay,
			Name:        "session_replay_new_device",
			Severity:    SeverityHigh,
			Description: "An established session was used from a new device identifier, or from a new ASN and user agent together.",
			Rationale:   "Stolen session cookies are typically replayed from a different host. Device ID change is the stronger signal. ASN-only or user-agent-only changes are ignored because mobile handoff and browser updates are common.",
			Tunables:    []string{"replay_require_device_change"},
		},
		{
			ID:          IDImpossibleTravel,
			Name:        "impossible_travel_in_session",
			Severity:    SeverityHigh,
			Description: "A session shows impossible travel and either an identity change or a return to the origin location.",
			Rationale:   "A single session appearing on two continents minutes apart is inconsistent with physical travel. A clean hop on a stable device is also how VPN egress looks, so this rule waits for a return to the origin or an identity change.",
			Tunables:    []string{"max_speed_kmh", "min_travel_km"},
		},
		{
			ID:          IDConcurrentNet,
			Name:        "concurrent_divergent_networks",
			Severity:    SeverityHigh,
			Description: "One session bounced between ASNs inside the concurrency window, or changed ASN together with device or user agent.",
			Rationale:   "Parallel use from divergent networks suggests a copied session. A single ASN change with a stable device is treated as handoff or VPN connect, which was the main false-positive source.",
			Tunables:    []string{"concurrency_window"},
		},
		{
			ID:          IDUseAfterRevoke,
			Name:        "token_use_after_revocation",
			Severity:    SeverityCritical,
			Description: "A session or token was used successfully after logout, session end, or revocation.",
			Rationale:   "A revoked credential should not succeed. Continued use indicates a copy that missed the revocation, or a log-ordering problem if clocks are skewed.",
			Tunables:    []string{"revoke_skew"},
		},
		{
			ID:          IDMintBurst,
			Name:        "token_minting_burst",
			Severity:    SeverityMedium,
			Description: "One client minted tokens faster than the configured burst threshold.",
			Rationale:   "A stolen client credential or a script replaying grants often produces a tight burst of token issues. Legitimate batch jobs and morning login storms can look the same, so the threshold is a tunable.",
			Tunables:    []string{"burst_count", "burst_window"},
		},
	}
}

// RuleByID looks up a catalog entry.
func RuleByID(id string) (Rule, bool) {
	for _, r := range Catalog() {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

package detect

import (
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/state"
)

// Config holds detection tunables. Zero values are filled by NewEngine.
type Config struct {
	ReuseGrace          time.Duration
	ReplayRequireDevice bool
	MaxSpeedKmh         float64
	MinTravelKm         float64
	ConcurrencyWindow   time.Duration
	RevokeSkew          time.Duration
	BurstCount          int
	BurstWindow         time.Duration
	MaxFutureSkew       time.Duration
	ReorderLateness     time.Duration
	ReorderMax          int
	State               state.Config
}

// DefaultConfig is the baseline used by make eval.
func DefaultConfig() Config {
	return Config{
		ReuseGrace:          0,
		ReplayRequireDevice: false,
		MaxSpeedKmh:         900,
		MinTravelKm:         500,
		ConcurrencyWindow:   3 * time.Minute,
		RevokeSkew:          2 * time.Minute,
		BurstCount:          25,
		BurstWindow:         30 * time.Second,
		MaxFutureSkew:       24 * time.Hour,
		ReorderLateness:     2 * time.Minute,
		ReorderMax:          10_000,
		State:               state.DefaultConfig(),
	}
}

// Detection is one fired rule.
type Detection struct {
	RuleID      string    `json:"rule_id"`
	Severity    Severity  `json:"severity"`
	Timestamp   time.Time `json:"timestamp"`
	EventID     string    `json:"event_id"`
	ActorID     string    `json:"actor_id"`
	ClientID    string    `json:"client_id"`
	SessionID   string    `json:"session_id,omitempty"`
	FamilyID    string    `json:"family_id,omitempty"`
	Summary     string    `json:"summary"`
	SubjectType string    `json:"subject_type"`
	SubjectID   string    `json:"subject_id"`
}

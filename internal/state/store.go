// Package state holds session, token-family, and client maps for the engine.
// The in-memory maps are the working set. OpenSQLite writes the same maps to a
// WAL-mode SQLite file so a restart keeps lineage for slow-burn reuse.
package state

import (
	"database/sql"
	"time"
)

// Config caps memory. Zero values are replaced by defaults in New.
type Config struct {
	SessionTTL                 time.Duration
	FamilyTTL                  time.Duration
	ClientTTL                  time.Duration
	MaxSessions                int
	MaxFamilies                int
	MaxClients                 int
	MaxRetiredTokensPerFamily  int
	MaxMintTimestampsPerClient int
	MaxObservationsPerSession  int
}

// DefaultConfig is sized for a single detector process.
func DefaultConfig() Config {
	return Config{
		SessionTTL:                 24 * time.Hour,
		FamilyTTL:                  24 * time.Hour,
		ClientTTL:                  1 * time.Hour,
		MaxSessions:                100_000,
		MaxFamilies:                100_000,
		MaxClients:                 10_000,
		MaxRetiredTokensPerFamily:  32,
		MaxMintTimestampsPerClient: 256,
		MaxObservationsPerSession:  32,
	}
}

func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.SessionTTL > 0 {
		d.SessionTTL = c.SessionTTL
	}
	if c.FamilyTTL > 0 {
		d.FamilyTTL = c.FamilyTTL
	}
	if c.ClientTTL > 0 {
		d.ClientTTL = c.ClientTTL
	}
	if c.MaxSessions > 0 {
		d.MaxSessions = c.MaxSessions
	}
	if c.MaxFamilies > 0 {
		d.MaxFamilies = c.MaxFamilies
	}
	if c.MaxClients > 0 {
		d.MaxClients = c.MaxClients
	}
	if c.MaxRetiredTokensPerFamily > 0 {
		d.MaxRetiredTokensPerFamily = c.MaxRetiredTokensPerFamily
	}
	if c.MaxMintTimestampsPerClient > 0 {
		d.MaxMintTimestampsPerClient = c.MaxMintTimestampsPerClient
	}
	if c.MaxObservationsPerSession > 0 {
		d.MaxObservationsPerSession = c.MaxObservationsPerSession
	}
	return d
}

// Observation is one successful network sighting of a session.
type Observation struct {
	Time      time.Time
	IP        string
	ASN       int
	UserAgent string
	DeviceID  string
	Lat       float64
	Lon       float64
	HasGeo    bool
}

// Session tracks one IdP session.
type Session struct {
	ID           string
	ActorID      string
	ClientID     string
	Established  Observation
	Last         Observation
	Observations []Observation
	RevokedAt    time.Time
	LastSeen     time.Time
	Fired        map[string]struct{}
}

// Family tracks refresh-token rotation for one grant.
type Family struct {
	ID        string
	ActorID   string
	ClientID  string
	SessionID string
	Current   string
	Retired   []string
	LastSeen  time.Time
}

// Client tracks recent token mints.
type Client struct {
	ID        string
	Mints     []time.Time
	LastSeen  time.Time
	BurstOpen bool
}

// Stats counts protective drops.
type Stats struct {
	EvictedSessions int
	EvictedFamilies int
	EvictedClients  int
	CappedRetired   int
	CappedMints     int
}

// Store is not safe for concurrent use. The engine is single-threaded.
type Store struct {
	cfg      Config
	sessions map[string]*Session
	families map[string]*Family
	clients  map[string]*Client
	Stats    Stats
	db       *sql.DB
	pending  pendingWrites
}

// pendingWrites holds the IDs changed since the last successful flush. true
// means upsert and false means delete.
type pendingWrites struct {
	sessions map[string]bool
	families map[string]bool
	clients  map[string]bool
}

func newPending() pendingWrites {
	return pendingWrites{
		sessions: make(map[string]bool),
		families: make(map[string]bool),
		clients:  make(map[string]bool),
	}
}

func (p pendingWrites) empty() bool {
	return len(p.sessions)+len(p.families)+len(p.clients) == 0
}

// mark records a change. Memory-only stores skip it because they never flush.
func (s *Store) mark(set map[string]bool, id string, live bool) {
	if s.db != nil {
		set[id] = live
	}
}

// New applies default bounds to any zero field in cfg.
func New(cfg Config) *Store {
	return &Store{
		cfg:      cfg.withDefaults(),
		sessions: make(map[string]*Session),
		families: make(map[string]*Family),
		clients:  make(map[string]*Client),
		pending:  newPending(),
	}
}

// Session returns the tracked session, or nil.
func (s *Store) Session(id string) *Session {
	if id == "" {
		return nil
	}
	return s.sessions[id]
}

// Family returns the tracked token family, or nil.
func (s *Store) Family(id string) *Family {
	if id == "" {
		return nil
	}
	return s.families[id]
}

// Client returns the tracked client bucket, or nil.
func (s *Store) Client(id string) *Client {
	if id == "" {
		return nil
	}
	return s.clients[id]
}

// EnsureSession returns the session, creating it if needed. Caps may evict the
// oldest entry. Every Ensure method marks the row for the next flush, so change
// a returned value only between its Ensure call and that flush.
func (s *Store) EnsureSession(id, actor, client string, now time.Time) *Session {
	if id == "" {
		return nil
	}
	s.mark(s.pending.sessions, id, true)
	if sess := s.sessions[id]; sess != nil {
		sess.LastSeen = now
		return sess
	}
	s.evictSessionsIfNeeded(now)
	sess := &Session{
		ID:       id,
		ActorID:  actor,
		ClientID: client,
		LastSeen: now,
		Fired:    make(map[string]struct{}),
	}
	s.sessions[id] = sess
	return sess
}

// EnsureFamily returns the token family, creating it if needed.
func (s *Store) EnsureFamily(id, actor, client, session string, now time.Time) *Family {
	if id == "" {
		return nil
	}
	s.mark(s.pending.families, id, true)
	if fam := s.families[id]; fam != nil {
		fam.LastSeen = now
		return fam
	}
	s.evictFamiliesIfNeeded(now)
	fam := &Family{
		ID:        id,
		ActorID:   actor,
		ClientID:  client,
		SessionID: session,
		LastSeen:  now,
	}
	s.families[id] = fam
	return fam
}

// EnsureClient returns the client bucket, creating it if needed.
func (s *Store) EnsureClient(id string, now time.Time) *Client {
	if id == "" {
		return nil
	}
	s.mark(s.pending.clients, id, true)
	if c := s.clients[id]; c != nil {
		c.LastSeen = now
		return c
	}
	s.evictClientsIfNeeded(now)
	c := &Client{ID: id, LastSeen: now}
	s.clients[id] = c
	return c
}

// Retire records a rotated refresh token, dropping the oldest when capped.
func (s *Store) Retire(fam *Family, tokenID string) {
	if fam == nil || tokenID == "" {
		return
	}
	for _, existing := range fam.Retired {
		if existing == tokenID {
			return
		}
	}
	fam.Retired = append(fam.Retired, tokenID)
	if len(fam.Retired) > s.cfg.MaxRetiredTokensPerFamily {
		fam.Retired = fam.Retired[1:]
		s.Stats.CappedRetired++
	}
}

// IsRetired reports whether tokenID was rotated out of the family.
func IsRetired(fam *Family, tokenID string) bool {
	if fam == nil || tokenID == "" {
		return false
	}
	for _, existing := range fam.Retired {
		if existing == tokenID {
			return true
		}
	}
	return false
}

// AddObservation appends a sighting and trims the ring.
func (s *Store) AddObservation(sess *Session, obs Observation) {
	if sess == nil {
		return
	}
	if sess.Established.Time.IsZero() {
		sess.Established = obs
	}
	sess.Last = obs
	sess.Observations = append(sess.Observations, obs)
	if len(sess.Observations) > s.cfg.MaxObservationsPerSession {
		sess.Observations = sess.Observations[1:]
	}
}

// RecordMint appends a mint timestamp inside the burst window.
func (s *Store) RecordMint(c *Client, ts time.Time, window time.Duration) {
	if c == nil {
		return
	}
	cutoff := ts.Add(-window)
	kept := c.Mints[:0]
	for _, m := range c.Mints {
		if !m.Before(cutoff) {
			kept = append(kept, m)
		}
	}
	c.Mints = append(kept, ts)
	if len(c.Mints) > s.cfg.MaxMintTimestampsPerClient {
		c.Mints = c.Mints[len(c.Mints)-s.cfg.MaxMintTimestampsPerClient:]
		s.Stats.CappedMints++
	}
}

// EvictExpired drops entries older than their TTL relative to now.
func (s *Store) EvictExpired(now time.Time) {
	for id, sess := range s.sessions {
		if now.Sub(sess.LastSeen) > s.cfg.SessionTTL {
			delete(s.sessions, id)
			s.mark(s.pending.sessions, id, false)
			s.Stats.EvictedSessions++
		}
	}
	for id, fam := range s.families {
		if now.Sub(fam.LastSeen) > s.cfg.FamilyTTL {
			delete(s.families, id)
			s.mark(s.pending.families, id, false)
			s.Stats.EvictedFamilies++
		}
	}
	for id, c := range s.clients {
		if now.Sub(c.LastSeen) > s.cfg.ClientTTL {
			delete(s.clients, id)
			s.mark(s.pending.clients, id, false)
			s.Stats.EvictedClients++
		}
	}
}

func (s *Store) evictSessionsIfNeeded(now time.Time) {
	s.EvictExpired(now)
	for len(s.sessions) >= s.cfg.MaxSessions {
		s.dropOldestSession()
	}
}

func (s *Store) evictFamiliesIfNeeded(now time.Time) {
	s.EvictExpired(now)
	for len(s.families) >= s.cfg.MaxFamilies {
		s.dropOldestFamily()
	}
}

func (s *Store) evictClientsIfNeeded(now time.Time) {
	s.EvictExpired(now)
	for len(s.clients) >= s.cfg.MaxClients {
		s.dropOldestClient()
	}
}

func (s *Store) dropOldestSession() {
	var oldestID string
	var oldest time.Time
	for id, sess := range s.sessions {
		if oldestID == "" || sess.LastSeen.Before(oldest) {
			oldestID = id
			oldest = sess.LastSeen
		}
	}
	if oldestID != "" {
		delete(s.sessions, oldestID)
		s.mark(s.pending.sessions, oldestID, false)
		s.Stats.EvictedSessions++
	}
}

func (s *Store) dropOldestFamily() {
	var oldestID string
	var oldest time.Time
	for id, fam := range s.families {
		if oldestID == "" || fam.LastSeen.Before(oldest) {
			oldestID = id
			oldest = fam.LastSeen
		}
	}
	if oldestID != "" {
		delete(s.families, oldestID)
		s.mark(s.pending.families, oldestID, false)
		s.Stats.EvictedFamilies++
	}
}

func (s *Store) dropOldestClient() {
	var oldestID string
	var oldest time.Time
	for id, c := range s.clients {
		if oldestID == "" || c.LastSeen.Before(oldest) {
			oldestID = id
			oldest = c.LastSeen
		}
	}
	if oldestID != "" {
		delete(s.clients, oldestID)
		s.mark(s.pending.clients, oldestID, false)
		s.Stats.EvictedClients++
	}
}

// Counts returns live map sizes.
func (s *Store) Counts() (sessions, families, clients int) {
	return len(s.sessions), len(s.families), len(s.clients)
}

// Flush writes rows changed since the last flush. Memory-only stores ignore it.
func (s *Store) Flush() error {
	if s.db == nil || s.pending.empty() {
		return nil
	}
	return s.persist()
}

// Close flushes and releases the SQLite handle.
func (s *Store) Close() error {
	if s.db == nil {
		return nil
	}
	if err := s.persist(); err != nil {
		_ = s.db.Close()
		s.db = nil
		return err
	}
	err := s.db.Close()
	s.db = nil
	return err
}

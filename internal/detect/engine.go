package detect

import (
	"fmt"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/geo"
	"github.com/jakekiernan/token-theft-detector/internal/schema"
	"github.com/jakekiernan/token-theft-detector/internal/state"
)

// Engine evaluates a time-ordered event stream. It is not safe for concurrent use.
type Engine struct {
	cfg          Config
	store        *state.Store
	watermark    time.Time
	seenIDs      map[string]time.Time
	useWallClock bool
	now          func() time.Time
	flushErr     error
	Stats        Stats
}

// Stats counts skipped or rejected events.
type Stats struct {
	Processed       int
	RejectedSkew    int
	DuplicateIDs    int
	ParseErrors     int
	EvictedSessions int
	EvictedFamilies int
	EvictedClients  int
	FlushErrors     int
}

// NewEngine fills zero tunables from DefaultConfig and uses an in-memory store.
func NewEngine(cfg Config) *Engine {
	return NewEngineWithStore(cfg, nil)
}

// NewEngineWithStore uses store when it is non-nil. A SQLite store lets
// session baselines and refresh-token families survive a process restart.
func NewEngineWithStore(cfg Config, store *state.Store) *Engine {
	if cfg.MaxSpeedKmh <= 0 {
		cfg.MaxSpeedKmh = DefaultConfig().MaxSpeedKmh
	}
	if cfg.MinTravelKm <= 0 {
		cfg.MinTravelKm = DefaultConfig().MinTravelKm
	}
	if cfg.ConcurrencyWindow <= 0 {
		cfg.ConcurrencyWindow = DefaultConfig().ConcurrencyWindow
	}
	if cfg.BurstCount <= 0 {
		cfg.BurstCount = DefaultConfig().BurstCount
	}
	if cfg.BurstWindow <= 0 {
		cfg.BurstWindow = DefaultConfig().BurstWindow
	}
	if cfg.MaxFutureSkew <= 0 {
		cfg.MaxFutureSkew = DefaultConfig().MaxFutureSkew
	}
	if cfg.ReorderLateness <= 0 {
		cfg.ReorderLateness = DefaultConfig().ReorderLateness
	}
	if cfg.ReorderMax <= 0 {
		cfg.ReorderMax = DefaultConfig().ReorderMax
	}
	if store == nil {
		store = state.New(cfg.State)
	}
	return &Engine{
		cfg:     cfg,
		store:   store,
		seenIDs: make(map[string]time.Time),
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// Close flushes persistent state.
func (e *Engine) Close() error {
	if e.store == nil {
		return nil
	}
	return e.store.Close()
}

// EnableWallClock rejects timestamps too far ahead of the process clock, so a
// single far-future event cannot wipe TTL state. It replaces the watermark
// check: a quiet feed may resume days later, and measuring that gap against the
// last event would reject everything that follows. Historical logs are in the
// past, so they still pass.
func (e *Engine) EnableWallClock() { e.useWallClock = true }

// RejectFuture reports whether ts is too far ahead of the process clock and
// counts it. Stream mode calls it before the reorder buffer, whose watermark a
// far-future event would otherwise push forward.
func (e *Engine) RejectFuture(ts time.Time) bool {
	if !e.aheadOfClock(ts) {
		return false
	}
	e.Stats.RejectedSkew++
	return true
}

// FlushErr returns the most recent state persistence error, or nil.
func (e *Engine) FlushErr() error { return e.flushErr }

// Config returns the engine configuration.
func (e *Engine) Config() Config { return e.cfg }

// Process evaluates one event and returns any detections it triggers.
func (e *Engine) Process(ev schema.Event) []Detection {
	if err := ev.Validate(); err != nil {
		e.Stats.ParseErrors++
		return nil
	}
	if e.rejectSkew(ev.Timestamp) {
		e.Stats.RejectedSkew++
		return nil
	}
	if _, dup := e.seenIDs[ev.EventID]; dup {
		e.Stats.DuplicateIDs++
		return nil
	}
	e.seenIDs[ev.EventID] = ev.Timestamp
	e.pruneSeen(ev.Timestamp)

	if ev.Timestamp.After(e.watermark) {
		e.watermark = ev.Timestamp
	}
	e.store.EvictExpired(ev.Timestamp)
	e.Stats.Processed++

	var out []Detection
	out = append(out, e.detectRefreshReuse(ev)...)
	out = append(out, e.detectUseAfterRevoke(ev)...)
	out = append(out, e.detectSessionSignals(ev)...)
	out = append(out, e.detectMintBurst(ev)...)
	e.applyLifecycle(ev)
	// Detection continues on a failed write. The rows stay dirty, so the next
	// flush retries them; the count and last error are reported to the caller.
	e.flushErr = e.store.Flush()
	if e.flushErr != nil {
		e.Stats.FlushErrors++
	}

	st := e.store.Stats
	e.Stats.EvictedSessions = st.EvictedSessions
	e.Stats.EvictedFamilies = st.EvictedFamilies
	e.Stats.EvictedClients = st.EvictedClients
	return out
}

func (e *Engine) rejectSkew(ts time.Time) bool {
	if e.useWallClock {
		return e.aheadOfClock(ts)
	}
	if e.watermark.IsZero() {
		return false
	}
	return ts.After(e.watermark.Add(e.cfg.MaxFutureSkew))
}

func (e *Engine) aheadOfClock(ts time.Time) bool {
	return e.useWallClock && ts.After(e.now().Add(e.cfg.MaxFutureSkew))
}

func (e *Engine) pruneSeen(now time.Time) {
	if len(e.seenIDs) < 50_000 {
		return
	}
	cutoff := now.Add(-e.cfg.State.SessionTTL)
	if e.cfg.State.SessionTTL <= 0 {
		cutoff = now.Add(-24 * time.Hour)
	}
	for id, ts := range e.seenIDs {
		if ts.Before(cutoff) {
			delete(e.seenIDs, id)
		}
	}
}

func (e *Engine) detectRefreshReuse(ev schema.Event) []Detection {
	if ev.EventType != schema.EventTokenRefresh {
		return nil
	}
	familyID := ev.TokenFamilyID
	if familyID == "" {
		return nil
	}
	fam := e.store.Family(familyID)
	if fam == nil {
		return nil
	}
	// The parent is the token the client presented. An IdP that does not detect
	// reuse accepts a retired parent and mints a new token, so checking only the
	// new ID would miss the replay that succeeded.
	if !state.IsRetired(fam, ev.ParentRefreshTokenID) && !state.IsRetired(fam, ev.RefreshTokenID) {
		return nil
	}
	if e.cfg.ReuseGrace > 0 && !fam.LastSeen.IsZero() && ev.Timestamp.Sub(fam.LastSeen) <= e.cfg.ReuseGrace {
		return nil
	}
	return []Detection{e.make(IDRefreshReuse, ev, "family", familyID,
		"retired refresh token presented after rotation")}
}

func (e *Engine) detectUseAfterRevoke(ev schema.Event) []Detection {
	if !ev.Success() {
		return nil
	}
	switch ev.EventType {
	case schema.EventSessionUse, schema.EventTokenUse, schema.EventTokenRefresh, schema.EventTokenIssue:
	default:
		return nil
	}
	if ev.SessionID == "" {
		return nil
	}
	sess := e.store.Session(ev.SessionID)
	if sess == nil || sess.RevokedAt.IsZero() {
		return nil
	}
	if ev.Timestamp.Before(sess.RevokedAt.Add(e.cfg.RevokeSkew)) {
		return nil
	}
	return []Detection{e.make(IDUseAfterRevoke, ev, "session", ev.SessionID,
		"successful use after logout or revocation")}
}

func (e *Engine) detectSessionSignals(ev schema.Event) []Detection {
	if !ev.Success() {
		return nil
	}
	switch ev.EventType {
	case schema.EventSessionStart, schema.EventSessionUse, schema.EventTokenUse, schema.EventTokenRefresh:
	default:
		return nil
	}
	if ev.SessionID == "" {
		return nil
	}
	sess := e.store.EnsureSession(ev.SessionID, ev.ActorID, ev.ClientID, ev.Timestamp)
	obs := observationFrom(ev)
	var out []Detection

	if !sess.Established.Time.IsZero() && ev.EventType != schema.EventSessionStart {
		if d := e.replayDetection(sess, ev); d != nil {
			out = append(out, *d)
		}
		if d := e.travelDetection(sess, ev); d != nil {
			out = append(out, *d)
		}
		if d := e.concurrentDetection(sess, ev); d != nil {
			out = append(out, *d)
		}
	}

	e.store.AddObservation(sess, obs)
	return out
}

func (e *Engine) replayDetection(sess *state.Session, ev schema.Event) *Detection {
	if _, fired := sess.Fired[IDSessionReplay]; fired {
		return nil
	}
	base := sess.Established
	deviceChanged := ev.DeviceID != "" && base.DeviceID != "" && ev.DeviceID != base.DeviceID
	asnChanged := ev.ASN != 0 && base.ASN != 0 && ev.ASN != base.ASN
	uaChanged := ev.UserAgent != "" && base.UserAgent != "" && ev.UserAgent != base.UserAgent

	fire := false
	if deviceChanged {
		fire = true
	} else if !e.cfg.ReplayRequireDevice && asnChanged && uaChanged {
		fire = true
	}
	if !fire {
		return nil
	}
	sess.Fired[IDSessionReplay] = struct{}{}
	d := e.make(IDSessionReplay, ev, "session", ev.SessionID, "session used from a new device or ASN and user agent")
	return &d
}

func (e *Engine) travelDetection(sess *state.Session, ev schema.Event) *Detection {
	if _, fired := sess.Fired[IDImpossibleTravel]; fired {
		return nil
	}
	obs := observationFrom(ev)
	if !obs.HasGeo {
		return nil
	}

	// A clean geo hop on a stable device is how VPN egress and bad mobile
	// geolocation usually look. Fire immediately only when identity also
	// changed. Otherwise wait until the origin location is seen again while
	// the distant sighting is still recent enough to be impossible travel.
	if dist, speed, hop := e.impossibleHop(sess.Last, obs); hop && identityChanged(sess.Established, obs) {
		return e.fireTravel(sess, ev, speed, dist)
	}
	for i, origin := range sess.Observations {
		if !e.nearOrigin(origin, obs) {
			continue
		}
		for _, mid := range sess.Observations[i+1:] {
			dist, speed, hop := e.impossibleHop(origin, mid)
			if !hop {
				continue
			}
			if _, _, back := e.impossibleHop(mid, obs); back {
				return e.fireTravel(sess, ev, speed, dist)
			}
		}
	}
	return nil
}

func (e *Engine) fireTravel(sess *state.Session, ev schema.Event, speed, dist float64) *Detection {
	sess.Fired[IDImpossibleTravel] = struct{}{}
	d := e.make(IDImpossibleTravel, ev, "session", ev.SessionID,
		fmt.Sprintf("implied speed %.0f km/h over %.0f km", speed, dist))
	return &d
}

func (e *Engine) concurrentDetection(sess *state.Session, ev schema.Event) *Detection {
	if _, fired := sess.Fired[IDConcurrentNet]; fired {
		return nil
	}
	if ev.ASN == 0 {
		return nil
	}
	windowStart := ev.Timestamp.Add(-e.cfg.ConcurrencyWindow)
	obs := observationFrom(ev)
	divergent := false
	bounced := false
	seenCurrent := false
	sawOtherAfterCurrent := false
	for _, prev := range sess.Observations {
		if prev.Time.Before(windowStart) {
			continue
		}
		if prev.ASN == 0 {
			continue
		}
		if prev.ASN != ev.ASN {
			divergent = true
			if seenCurrent {
				sawOtherAfterCurrent = true
			}
			continue
		}
		seenCurrent = true
	}
	bounced = seenCurrent && sawOtherAfterCurrent
	if !divergent {
		return nil
	}
	// A single ASN change with the same device and user agent is a handoff
	// or VPN connect. Concurrent theft shows up as a bounce back to the
	// earlier network, or as a network split plus an identity change.
	if !bounced && !identityChanged(sess.Established, obs) {
		return nil
	}
	sess.Fired[IDConcurrentNet] = struct{}{}
	d := e.make(IDConcurrentNet, ev, "session", ev.SessionID,
		fmt.Sprintf("session seen on two ASNs within %s", e.cfg.ConcurrencyWindow))
	return &d
}

func (e *Engine) impossibleHop(from, to state.Observation) (dist, speed float64, ok bool) {
	if !from.HasGeo || !to.HasGeo {
		return 0, 0, false
	}
	dt := to.Time.Sub(from.Time).Seconds()
	if dt <= 0 {
		return 0, 0, false
	}
	dist = geo.DistanceKm(from.Lat, from.Lon, to.Lat, to.Lon)
	if dist < e.cfg.MinTravelKm {
		return dist, 0, false
	}
	speed = geo.SpeedKmh(dist, dt)
	return dist, speed, speed > e.cfg.MaxSpeedKmh
}

func (e *Engine) nearOrigin(a, b state.Observation) bool {
	if !a.HasGeo || !b.HasGeo {
		return false
	}
	return geo.DistanceKm(a.Lat, a.Lon, b.Lat, b.Lon) < e.cfg.MinTravelKm
}

func identityChanged(base, obs state.Observation) bool {
	if base.DeviceID != "" && obs.DeviceID != "" && base.DeviceID != obs.DeviceID {
		return true
	}
	if base.UserAgent != "" && obs.UserAgent != "" && base.UserAgent != obs.UserAgent {
		return true
	}
	return false
}

func (e *Engine) detectMintBurst(ev schema.Event) []Detection {
	if !ev.Success() {
		return nil
	}
	switch ev.EventType {
	case schema.EventTokenIssue, schema.EventTokenRefresh:
	default:
		return nil
	}
	client := e.store.EnsureClient(ev.ClientID, ev.Timestamp)
	e.store.RecordMint(client, ev.Timestamp, e.cfg.BurstWindow)
	if len(client.Mints) < e.cfg.BurstCount {
		client.BurstOpen = false
		return nil
	}
	if client.BurstOpen {
		return nil
	}
	client.BurstOpen = true
	return []Detection{e.make(IDMintBurst, ev, "client", ev.ClientID,
		fmt.Sprintf("%d token mints in %s", len(client.Mints), e.cfg.BurstWindow))}
}

func (e *Engine) applyLifecycle(ev schema.Event) {
	switch ev.EventType {
	case schema.EventTokenIssue:
		if ev.Success() && ev.TokenFamilyID != "" && ev.RefreshTokenID != "" {
			fam := e.store.EnsureFamily(ev.TokenFamilyID, ev.ActorID, ev.ClientID, ev.SessionID, ev.Timestamp)
			if fam.Current == "" {
				fam.Current = ev.RefreshTokenID
			}
		}
	case schema.EventTokenRefresh:
		e.applyRefresh(ev)
	case schema.EventLogout, schema.EventSessionEnd, schema.EventTokenRevoke:
		if ev.SessionID != "" {
			sess := e.store.EnsureSession(ev.SessionID, ev.ActorID, ev.ClientID, ev.Timestamp)
			if sess.RevokedAt.IsZero() || ev.Timestamp.Before(sess.RevokedAt) {
				sess.RevokedAt = ev.Timestamp
			}
		}
	}
}

func (e *Engine) applyRefresh(ev schema.Event) {
	if ev.TokenFamilyID == "" {
		return
	}
	fam := e.store.EnsureFamily(ev.TokenFamilyID, ev.ActorID, ev.ClientID, ev.SessionID, ev.Timestamp)
	presented := ev.ParentRefreshTokenID
	if presented == "" {
		presented = ev.RefreshTokenID
	}
	if !ev.Success() {
		return
	}
	if presented != "" && fam.Current != "" && presented == fam.Current && ev.RefreshTokenID != "" && ev.RefreshTokenID != fam.Current {
		e.store.Retire(fam, fam.Current)
		fam.Current = ev.RefreshTokenID
		return
	}
	if fam.Current == "" && ev.RefreshTokenID != "" {
		fam.Current = ev.RefreshTokenID
	}
}

func (e *Engine) make(ruleID string, ev schema.Event, subjectType, subjectID, summary string) Detection {
	rule, _ := RuleByID(ruleID)
	return Detection{
		RuleID:      ruleID,
		Severity:    rule.Severity,
		Timestamp:   ev.Timestamp,
		EventID:     ev.EventID,
		ActorID:     ev.ActorID,
		ClientID:    ev.ClientID,
		SessionID:   ev.SessionID,
		FamilyID:    ev.TokenFamilyID,
		Summary:     summary,
		SubjectType: subjectType,
		SubjectID:   subjectID,
	}
}

func observationFrom(ev schema.Event) state.Observation {
	obs := state.Observation{
		Time:      ev.Timestamp,
		IP:        ev.IP,
		ASN:       ev.ASN,
		UserAgent: ev.UserAgent,
		DeviceID:  ev.DeviceID,
	}
	if ev.HasGeo() {
		obs.HasGeo = true
		obs.Lat = *ev.Lat
		obs.Lon = *ev.Lon
	}
	return obs
}

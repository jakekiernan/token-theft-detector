// Package synth builds the labeled dataset used by make eval and make demo.
package synth

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

// Options control dataset size and RNG seed.
type Options struct {
	Seed           uint64
	Users          int
	BenignSessions int
	AttacksPerRule int
	Start          time.Time
}

// DefaultOptions is the dataset used by make eval and make demo.
func DefaultOptions() Options {
	return Options{
		Seed:           42,
		Users:          40,
		BenignSessions: 80,
		AttacksPerRule: 8,
		Start:          time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	}
}

// Label marks the expected detection window for one injected attack.
type Label struct {
	ID          string    `json:"id"`
	RuleID      string    `json:"rule_id"`
	SubjectType string    `json:"subject_type"`
	SubjectID   string    `json:"subject_id"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
}

// Dataset is generated events plus labels.
type Dataset struct {
	Events []schema.Event
	Labels []Label
}

type city struct {
	Name    string
	Country string
	Lat     float64
	Lon     float64
	ASN     int
	IPPref  string
}

var cities = []city{
	{"New York", "US", 40.7128, -74.0060, 7922, "192.0.2"},
	{"Chicago", "US", 41.8781, -87.6298, 7922, "192.0.2"},
	{"San Francisco", "US", 37.7749, -122.4194, 16509, "198.51.100"},
	{"London", "GB", 51.5074, -0.1278, 2856, "203.0.113"},
	{"Tokyo", "JP", 35.6762, 139.6503, 2516, "203.0.113"},
	{"Sydney", "AU", -33.8688, 151.2093, 1221, "198.51.100"},
}

var mobileASNs = []int{20057, 21928, 6167}

// Generate builds a deterministic labeled dataset.
func Generate(opts Options) Dataset {
	if opts.Users <= 0 {
		opts.Users = DefaultOptions().Users
	}
	if opts.BenignSessions <= 0 {
		opts.BenignSessions = DefaultOptions().BenignSessions
	}
	if opts.AttacksPerRule <= 0 {
		opts.AttacksPerRule = DefaultOptions().AttacksPerRule
	}
	if opts.Start.IsZero() {
		opts.Start = DefaultOptions().Start
	}
	rng := rand.New(rand.NewPCG(opts.Seed, opts.Seed^0x9e3779b97f4a7c15))
	g := &generator{rng: rng, opts: opts, seq: 0}
	g.benign()
	g.falsePositiveBait()
	g.attacks()
	sort.SliceStable(g.events, func(i, j int) bool {
		if g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
			return g.events[i].EventID < g.events[j].EventID
		}
		return g.events[i].Timestamp.Before(g.events[j].Timestamp)
	})
	return Dataset{Events: g.events, Labels: g.labels}
}

type generator struct {
	rng    *rand.Rand
	opts   Options
	seq    int
	events []schema.Event
	labels []Label
}

func (g *generator) nextID(prefix string) string {
	g.seq++
	return fmt.Sprintf("%s-%06d", prefix, g.seq)
}

func (g *generator) add(ev schema.Event) {
	if ev.EventID == "" {
		ev.EventID = g.nextID("evt")
	}
	if ev.Source == "" {
		ev.Source = schema.SourceNormalized
	}
	if ev.Outcome == "" {
		ev.Outcome = schema.OutcomeSuccess
	}
	g.events = append(g.events, ev)
}

func (g *generator) user(i int) string {
	return fmt.Sprintf("user-%03d", i%g.opts.Users)
}

func (g *generator) jitter(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}
	return time.Duration(g.rng.Int64N(int64(limit)))
}

func (g *generator) city(i int) city {
	n := len(cities)
	return cities[(i+g.rng.IntN(n))%n]
}

func (g *generator) farCity(home city) city {
	away := cities[g.rng.IntN(len(cities))]
	for n := 0; n < len(cities) && away.Name == home.Name; n++ {
		away = cities[(n+1)%len(cities)]
	}
	if away.Name == home.Name {
		away = cities[(indexOfCity(home)+3)%len(cities)]
	}
	return away
}

func indexOfCity(c city) int {
	for i, item := range cities {
		if item.Name == c.Name {
			return i
		}
	}
	return 0
}

func (g *generator) benign() {
	for i := 0; i < g.opts.BenignSessions; i++ {
		c := g.city(i)
		start := g.opts.Start.Add(time.Duration(i)*3*time.Minute + g.jitter(20*time.Second))
		actor := g.user(i)
		session := g.nextID("sess")
		device := fmt.Sprintf("dev-%03d", i)
		ua := "Mozilla/5.0 Chrome/120.0.0.0"
		client := "app-web"
		ip := fmt.Sprintf("%s.%d", c.IPPref, 10+(i%40))
		g.sessionLife(start, actor, client, session, device, ua, ip, c, nil)

		if i%5 == 0 {
			fam := g.nextID("fam")
			r0 := g.nextID("rt")
			r1 := g.nextID("rt")
			g.add(tokenEvent(start.Add(2*time.Minute), actor, client, session, fam, r0, "", schema.EventTokenIssue, ip, c, device, ua))
			g.add(tokenEvent(start.Add(12*time.Minute), actor, client, session, fam, r1, r0, schema.EventTokenRefresh, ip, c, device, ua))
		}
	}
}

func (g *generator) sessionLife(start time.Time, actor, client, session, device, ua, ip string, c city, tags []string) {
	lat, lon := c.Lat, c.Lon
	base := schema.Event{
		ActorID:     actor,
		ClientID:    client,
		SessionID:   session,
		DeviceID:    device,
		UserAgent:   ua,
		IP:          ip,
		ASN:         c.ASN,
		Lat:         &lat,
		Lon:         &lon,
		City:        c.Name,
		Country:     c.Country,
		NetworkTags: tags,
	}
	ev := base
	ev.Timestamp = start
	ev.EventType = schema.EventSessionStart
	g.add(ev)

	ev = base
	ev.Timestamp = start.Add(8 * time.Minute)
	ev.EventType = schema.EventSessionUse
	g.add(ev)

	ev = base
	ev.Timestamp = start.Add(25 * time.Minute)
	ev.EventType = schema.EventSessionUse
	g.add(ev)

	ev = base
	ev.Timestamp = start.Add(50 * time.Minute)
	ev.EventType = schema.EventLogout
	g.add(ev)
}

func (g *generator) falsePositiveBait() {
	// Mobile handoff: ASN changes, device and UA stay put. Spaced inside the
	// concurrency window so a naive TTD-004 would false-positive.
	for i := 0; i < 10; i++ {
		start := g.opts.Start.Add(6*time.Hour + time.Duration(i)*10*time.Minute + g.jitter(15*time.Second))
		actor := g.user(i + 3)
		session := g.nextID("mob")
		device := fmt.Sprintf("phone-%03d", i)
		ua := "Mozilla/5.0 Mobile Safari/17.0"
		c := g.city(i)
		lat, lon := c.Lat, c.Lon
		hop := 60*time.Second + g.jitter(50*time.Second)
		nextASN := mobileASNs[(i+1)%len(mobileASNs)]
		g.add(schema.Event{
			Timestamp: start, EventType: schema.EventSessionStart, ActorID: actor, ClientID: "app-mobile",
			SessionID: session, DeviceID: device, UserAgent: ua, IP: "192.0.2.80", ASN: mobileASNs[i%len(mobileASNs)],
			Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country, NetworkTags: []string{"mobile"},
		})
		lat2, lon2 := c.Lat+0.05, c.Lon+0.05
		g.add(schema.Event{
			Timestamp: start.Add(hop), EventType: schema.EventSessionUse, ActorID: actor, ClientID: "app-mobile",
			SessionID: session, DeviceID: device, UserAgent: ua, IP: "192.0.2.81", ASN: nextASN,
			Lat: &lat2, Lon: &lon2, City: c.Name, Country: c.Country, NetworkTags: []string{"mobile"},
		})
		g.add(schema.Event{
			Timestamp: start.Add(40 * time.Minute), EventType: schema.EventLogout, ActorID: actor, ClientID: "app-mobile",
			SessionID: session, DeviceID: device, UserAgent: ua, IP: "192.0.2.81", ASN: nextASN,
			Lat: &lat2, Lon: &lon2, City: c.Name, Country: c.Country, NetworkTags: []string{"mobile"},
		})
	}

	// VPN egress jump: same device, continent-scale geo change, then the
	// session stays on the VPN egress.
	for i := 0; i < 6; i++ {
		start := g.opts.Start.Add(8*time.Hour + time.Duration(i)*12*time.Minute + g.jitter(15*time.Second))
		actor := g.user(i + 7)
		session := g.nextID("vpn")
		device := fmt.Sprintf("laptop-%03d", i)
		ua := "Mozilla/5.0 Chrome/120.0.0.0"
		home := g.city(i)
		vpn := g.farCity(home)
		hop := 90*time.Second + g.jitter(40*time.Second)
		lat, lon := home.Lat, home.Lon
		g.add(schema.Event{
			Timestamp: start, EventType: schema.EventSessionStart, ActorID: actor, ClientID: "app-web",
			SessionID: session, DeviceID: device, UserAgent: ua, IP: "192.0.2.90", ASN: home.ASN,
			Lat: &lat, Lon: &lon, City: home.Name, Country: home.Country, NetworkTags: []string{"vpn"},
		})
		lat2, lon2 := vpn.Lat, vpn.Lon
		g.add(schema.Event{
			Timestamp: start.Add(hop), EventType: schema.EventSessionUse, ActorID: actor, ClientID: "app-web",
			SessionID: session, DeviceID: device, UserAgent: ua, IP: "203.0.113.40", ASN: vpn.ASN,
			Lat: &lat2, Lon: &lon2, City: vpn.Name, Country: vpn.Country, NetworkTags: []string{"vpn"},
		})
		g.add(schema.Event{
			Timestamp: start.Add(30 * time.Minute), EventType: schema.EventLogout, ActorID: actor, ClientID: "app-web",
			SessionID: session, DeviceID: device, UserAgent: ua, IP: "203.0.113.40", ASN: vpn.ASN,
			Lat: &lat2, Lon: &lon2, City: vpn.Name, Country: vpn.Country, NetworkTags: []string{"vpn"},
		})
	}

	// CGNAT: many users share one address. Distinct sessions must not look like
	// concurrent use of one session.
	sharedIP := "100.64.0.10"
	for i := 0; i < 12; i++ {
		start := g.opts.Start.Add(10*time.Hour + time.Duration(i)*time.Minute)
		c := cities[1]
		lat, lon := c.Lat, c.Lon
		session := g.nextID("cgn")
		g.add(schema.Event{
			Timestamp: start, EventType: schema.EventSessionStart, ActorID: g.user(i + 10), ClientID: "app-web",
			SessionID: session, DeviceID: fmt.Sprintf("cgn-%03d", i), UserAgent: "Mozilla/5.0 Chrome/120.0.0.0",
			IP: sharedIP, ASN: 7922, Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country, NetworkTags: []string{"cgnat"},
		})
		g.add(schema.Event{
			Timestamp: start.Add(5 * time.Minute), EventType: schema.EventLogout, ActorID: g.user(i + 10), ClientID: "app-web",
			SessionID: session, DeviceID: fmt.Sprintf("cgn-%03d", i), UserAgent: "Mozilla/5.0 Chrome/120.0.0.0",
			IP: sharedIP, ASN: 7922, Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country, NetworkTags: []string{"cgnat"},
		})
	}

	// Browser UA bump, same device and ASN.
	for i := 0; i < 5; i++ {
		start := g.opts.Start.Add(11*time.Hour + time.Duration(i)*8*time.Minute)
		c := cities[2]
		lat, lon := c.Lat, c.Lon
		session := g.nextID("ua")
		device := fmt.Sprintf("desk-%03d", i)
		g.add(schema.Event{
			Timestamp: start, EventType: schema.EventSessionStart, ActorID: g.user(i), ClientID: "app-web",
			SessionID: session, DeviceID: device, UserAgent: "Mozilla/5.0 Chrome/120.0.0.0",
			IP: "198.51.100.20", ASN: c.ASN, Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country,
		})
		g.add(schema.Event{
			Timestamp: start.Add(15 * time.Minute), EventType: schema.EventSessionUse, ActorID: g.user(i), ClientID: "app-web",
			SessionID: session, DeviceID: device, UserAgent: "Mozilla/5.0 Chrome/121.0.0.0",
			IP: "198.51.100.20", ASN: c.ASN, Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country,
		})
	}
}

func (g *generator) attacks() {
	for i := 0; i < g.opts.AttacksPerRule; i++ {
		g.attackReuse(i)
		g.attackReplay(i)
		g.attackTravel(i)
		g.attackConcurrent(i)
		g.attackRevoke(i)
	}
	g.attackBurst()
}

func (g *generator) attackReuse(i int) {
	start := g.opts.Start.Add(12*time.Hour + time.Duration(i)*15*time.Minute)
	actor := g.user(i)
	session := g.nextID("atk-sess")
	fam := g.nextID("atk-fam")
	r0 := g.nextID("atk-rt")
	r1 := g.nextID("atk-rt")
	c := cities[0]
	device := "legit-device"
	ua := "Mozilla/5.0 Chrome/120.0.0.0"
	ip := "192.0.2.15"
	g.sessionLife(start, actor, "app-web", session, device, ua, ip, c, nil)
	g.add(tokenEvent(start.Add(1*time.Minute), actor, "app-web", session, fam, r0, "", schema.EventTokenIssue, ip, c, device, ua))
	g.add(tokenEvent(start.Add(6*time.Minute), actor, "app-web", session, fam, r1, r0, schema.EventTokenRefresh, ip, c, device, ua))
	reuseAt := start.Add(9 * time.Minute)
	// Keep device, UA, and ASN stable so this incident scores TTD-001 only.
	// An IdP with reuse detection logs the retired token alone. One without it
	// accepts the token and mints another, which is the more damaging case.
	minted := r0
	if i%2 == 1 {
		minted = r1 + "-replayed"
	}
	g.add(tokenEvent(reuseAt, actor, "app-web", session, fam, minted, r0, schema.EventTokenRefresh, ip, c, device, ua))
	g.labels = append(g.labels, Label{
		ID: g.nextID("lbl"), RuleID: "TTD-001", SubjectType: "family", SubjectID: fam,
		Start: reuseAt.Add(-time.Minute), End: reuseAt.Add(time.Minute),
	})
}

func (g *generator) attackReplay(i int) {
	start := g.opts.Start.Add(15*time.Hour + time.Duration(i)*12*time.Minute)
	actor := g.user(i + 1)
	session := g.nextID("atk-sess")
	c := cities[1]
	g.sessionLife(start, actor, "app-web", session, "victim-device", "Mozilla/5.0 Chrome/120.0.0.0", "192.0.2.30", c, nil)
	replayAt := start.Add(18 * time.Minute)
	lat, lon := c.Lat, c.Lon
	g.add(schema.Event{
		Timestamp: replayAt, EventType: schema.EventSessionUse, ActorID: actor, ClientID: "app-web",
		SessionID: session, DeviceID: "attacker-device", UserAgent: "Mozilla/5.0 EvilClient",
		IP: "198.51.100.88", ASN: 16509, Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country,
	})
	g.labels = append(g.labels, Label{
		ID: g.nextID("lbl"), RuleID: "TTD-002", SubjectType: "session", SubjectID: session,
		Start: replayAt.Add(-time.Minute), End: replayAt.Add(time.Minute),
	})
}

func (g *generator) attackTravel(i int) {
	start := g.opts.Start.Add(18*time.Hour + time.Duration(i)*12*time.Minute + g.jitter(10*time.Second))
	actor := g.user(i + 2)
	session := g.nextID("atk-sess")
	home := g.city(i)
	away := g.farCity(home)
	device := "travel-device"
	ua := "Mozilla/5.0 Chrome/120.0.0.0"
	lat, lon := home.Lat, home.Lon
	g.add(schema.Event{
		Timestamp: start, EventType: schema.EventSessionStart, ActorID: actor, ClientID: "app-web",
		SessionID: session, DeviceID: device, UserAgent: ua, IP: "192.0.2.44", ASN: home.ASN,
		Lat: &lat, Lon: &lon, City: home.Name, Country: home.Country,
	})
	travelAt := start.Add(12 * time.Minute)
	lat2, lon2 := away.Lat, away.Lon
	g.add(schema.Event{
		Timestamp: travelAt, EventType: schema.EventSessionUse, ActorID: actor, ClientID: "app-web",
		SessionID: session, DeviceID: device, UserAgent: ua, IP: "203.0.113.90", ASN: away.ASN,
		Lat: &lat2, Lon: &lon2, City: away.Name, Country: away.Country,
	})
	// Victim is still active at the origin. A VPN hop would stay on the distant egress.
	returnAt := travelAt.Add(2 * time.Minute)
	g.add(schema.Event{
		Timestamp: returnAt, EventType: schema.EventSessionUse, ActorID: actor, ClientID: "app-web",
		SessionID: session, DeviceID: device, UserAgent: ua, IP: "192.0.2.44", ASN: home.ASN,
		Lat: &lat, Lon: &lon, City: home.Name, Country: home.Country,
	})
	g.labels = append(g.labels, Label{
		ID: g.nextID("lbl"), RuleID: "TTD-003", SubjectType: "session", SubjectID: session,
		Start: travelAt.Add(-time.Minute), End: returnAt.Add(time.Minute),
	})
}

func (g *generator) attackConcurrent(i int) {
	start := g.opts.Start.Add(20*time.Hour + time.Duration(i)*10*time.Minute + g.jitter(10*time.Second))
	actor := g.user(i + 4)
	session := g.nextID("atk-sess")
	c := g.city(i + 2)
	lat, lon := c.Lat, c.Lon
	device := "conc-device"
	ua := "Mozilla/5.0 Chrome/120.0.0.0"
	g.add(schema.Event{
		Timestamp: start, EventType: schema.EventSessionStart, ActorID: actor, ClientID: "app-web",
		SessionID: session, DeviceID: device, UserAgent: ua, IP: "198.51.100.10", ASN: 16509,
		Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country,
	})
	concAt := start.Add(45 * time.Second)
	g.add(schema.Event{
		Timestamp: concAt, EventType: schema.EventSessionUse, ActorID: actor, ClientID: "app-web",
		SessionID: session, DeviceID: device, UserAgent: ua, IP: "203.0.113.10", ASN: 2856,
		Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country,
	})
	// Origin network is still in use. A handoff would stay on the new ASN.
	returnAt := concAt.Add(45 * time.Second)
	g.add(schema.Event{
		Timestamp: returnAt, EventType: schema.EventSessionUse, ActorID: actor, ClientID: "app-web",
		SessionID: session, DeviceID: device, UserAgent: ua, IP: "198.51.100.10", ASN: 16509,
		Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country,
	})
	g.labels = append(g.labels, Label{
		ID: g.nextID("lbl"), RuleID: "TTD-004", SubjectType: "session", SubjectID: session,
		Start: concAt.Add(-time.Minute), End: returnAt.Add(time.Minute),
	})
}

func (g *generator) attackRevoke(i int) {
	start := g.opts.Start.Add(22*time.Hour + time.Duration(i)*10*time.Minute)
	actor := g.user(i + 5)
	session := g.nextID("atk-sess")
	c := cities[0]
	g.sessionLife(start, actor, "app-web", session, "revoke-device", "Mozilla/5.0 Chrome/120.0.0.0", "192.0.2.55", c, nil)
	// sessionLife already logs out at +50m. Use after that, beyond revoke skew.
	useAt := start.Add(55 * time.Minute)
	lat, lon := c.Lat, c.Lon
	g.add(schema.Event{
		Timestamp: useAt, EventType: schema.EventSessionUse, ActorID: actor, ClientID: "app-web",
		SessionID: session, DeviceID: "revoke-device", UserAgent: "Mozilla/5.0 Chrome/120.0.0.0",
		IP: "192.0.2.55", ASN: c.ASN, Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country,
	})
	g.labels = append(g.labels, Label{
		ID: g.nextID("lbl"), RuleID: "TTD-005", SubjectType: "session", SubjectID: session,
		Start: useAt.Add(-time.Minute), End: useAt.Add(time.Minute),
	})
}

func (g *generator) attackBurst() {
	start := g.opts.Start.Add(26 * time.Hour)
	c := cities[0]
	lat, lon := c.Lat, c.Lon
	for i := 0; i < 30; i++ {
		fam := g.nextID("burst-fam")
		rt := g.nextID("burst-rt")
		g.add(schema.Event{
			Timestamp: start.Add(time.Duration(i) * 300 * time.Millisecond),
			EventType: schema.EventTokenIssue, ActorID: g.user(i), ClientID: "app-burst",
			SessionID: g.nextID("burst-sess"), TokenFamilyID: fam, RefreshTokenID: rt,
			DeviceID: "burst-device", UserAgent: "burst-client/1.0",
			IP: "192.0.2.200", ASN: c.ASN, Lat: &lat, Lon: &lon, City: c.Name, Country: c.Country,
		})
	}
	g.labels = append(g.labels, Label{
		ID: g.nextID("lbl"), RuleID: "TTD-006", SubjectType: "client", SubjectID: "app-burst",
		Start: start, End: start.Add(30 * time.Second),
	})
}

func tokenEvent(ts time.Time, actor, client, session, fam, refresh, parent string, typ schema.EventType, ip string, c city, device, ua string) schema.Event {
	lat, lon := c.Lat, c.Lon
	return schema.Event{
		Timestamp:            ts,
		EventType:            typ,
		ActorID:              actor,
		ClientID:             client,
		SessionID:            session,
		TokenFamilyID:        fam,
		RefreshTokenID:       refresh,
		ParentRefreshTokenID: parent,
		IP:                   ip,
		ASN:                  c.ASN,
		UserAgent:            ua,
		DeviceID:             device,
		Lat:                  &lat,
		Lon:                  &lon,
		City:                 c.Name,
		Country:              c.Country,
	}
}

// WriteJSONL writes events in the requested format plus labels.json.
func WriteJSONL(dir, format string, ds Dataset) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	path := filepath.Join(dir, "events.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // path is joined under the caller-supplied output directory
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	enc := json.NewEncoder(f)
	for _, ev := range ds.Events {
		var row any
		switch format {
		case "okta":
			row = toOkta(ev)
		case "entra":
			row = toEntra(ev)
		default:
			row = ev
		}
		if err := enc.Encode(row); err != nil {
			return err
		}
	}
	labels, err := json.MarshalIndent(map[string]any{"labels": ds.Labels}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "labels.json"), labels, 0o600)
}

func toOkta(ev schema.Event) map[string]any {
	debug := map[string]string{
		"clientId":             ev.ClientID,
		"sessionId":            ev.SessionID,
		"deviceId":             ev.DeviceID,
		"tokenFamilyId":        ev.TokenFamilyID,
		"refreshTokenId":       ev.RefreshTokenID,
		"parentRefreshTokenId": ev.ParentRefreshTokenID,
		"tokenId":              ev.TokenID,
	}
	if len(ev.NetworkTags) > 0 {
		debug["networkTags"] = joinTags(ev.NetworkTags)
	}
	if ev.EventType == schema.EventTokenRefresh {
		debug["grantType"] = "refresh_token"
	}
	result := "FAILURE"
	if ev.Outcome == schema.OutcomeSuccess || ev.Outcome == "" {
		result = "SUCCESS"
	}
	geo := map[string]any{}
	if ev.Lat != nil && ev.Lon != nil {
		geo["lat"] = *ev.Lat
		geo["lon"] = *ev.Lon
	}
	return map[string]any{
		"uuid":      ev.EventID,
		"published": ev.Timestamp.UTC().Format(time.RFC3339Nano),
		"eventType": oktaEventType(ev.EventType),
		"actor": map[string]any{
			"id":          ev.ActorID,
			"alternateId": ev.ActorID + "@examplecorp.com",
			"type":        "User",
		},
		"client": map[string]any{
			"ipAddress": ev.IP,
			"device":    ev.DeviceID,
			"userAgent": map[string]any{"rawUserAgent": ev.UserAgent},
			"geographicalContext": map[string]any{
				"city":        ev.City,
				"country":     ev.Country,
				"geolocation": geo,
			},
		},
		"authenticationContext": map[string]any{"externalSessionId": ev.SessionID},
		"outcome":               map[string]any{"result": result},
		"securityContext":       map[string]any{"asNumber": ev.ASN},
		"debugContext":          map[string]any{"debugData": debug},
		"target": []map[string]any{{
			"id": ev.ClientID, "type": "AppInstance", "alternateId": ev.ClientID,
		}},
	}
}

func oktaEventType(t schema.EventType) string {
	switch t {
	case schema.EventSessionStart:
		return "user.session.start"
	case schema.EventSessionEnd:
		return "user.session.end"
	case schema.EventSessionUse:
		return "user.authentication.sso"
	case schema.EventTokenIssue:
		return "app.oauth2.token.grant.access_token"
	case schema.EventTokenRefresh:
		return "app.oauth2.token.grant.refresh_token"
	case schema.EventTokenUse:
		return "user.authentication.sso"
	case schema.EventTokenRevoke:
		return "app.oauth2.as.token.revoke"
	case schema.EventLogout:
		return "user.authentication.slo"
	default:
		return "user.authentication.sso"
	}
}

func toEntra(ev schema.Event) map[string]any {
	errCode := 0
	if ev.Outcome == schema.OutcomeFailure {
		errCode = 50126
	}
	incoming := "none"
	interactive := ev.EventType == schema.EventSessionStart
	if ev.EventType == schema.EventTokenRefresh {
		incoming = "refreshToken"
		interactive = false
	}
	row := map[string]any{
		"id":                     ev.EventID,
		"createdDateTime":        ev.Timestamp.UTC().Format(time.RFC3339Nano),
		"userId":                 ev.ActorID,
		"userPrincipalName":      ev.ActorID + "@examplecorp.com",
		"appId":                  ev.ClientID,
		"ipAddress":              ev.IP,
		"userAgent":              ev.UserAgent,
		"sessionId":              ev.SessionID,
		"uniqueTokenIdentifier":  ev.TokenID,
		"incomingTokenType":      incoming,
		"isInteractive":          interactive,
		"autonomousSystemNumber": ev.ASN,
		"refreshTokenId":         ev.RefreshTokenID,
		"parentRefreshTokenId":   ev.ParentRefreshTokenID,
		"tokenFamilyId":          ev.TokenFamilyID,
		"eventType":              string(ev.EventType),
		"deviceDetail": map[string]any{
			"deviceId":        ev.DeviceID,
			"browser":         ev.UserAgent,
			"operatingSystem": "synthetic",
		},
		"location": map[string]any{
			"city":            ev.City,
			"countryOrRegion": ev.Country,
			"geoCoordinates":  map[string]any{},
		},
		"status":      map[string]any{"errorCode": errCode},
		"networkTags": ev.NetworkTags,
	}
	if ev.Lat != nil && ev.Lon != nil {
		row["location"].(map[string]any)["geoCoordinates"] = map[string]any{
			"latitude":  *ev.Lat,
			"longitude": *ev.Lon,
		}
	}
	return row
}

func joinTags(tags []string) string {
	out := ""
	for i, t := range tags {
		if i > 0 {
			out += ","
		}
		out += t
	}
	return out
}

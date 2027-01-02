package ssf

import (
	"crypto/ecdsa"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/detect"
)

// Delivery method URIs from SSF 1.0 §6.1.
const (
	MethodPush = "urn:ietf:rfc:8935"
	MethodPoll = "urn:ietf:rfc:8936"

	statusEnabled  = "enabled"
	statusPaused   = "paused"
	statusDisabled = "disabled"

	defaultSubjectsAll  = "ALL"
	defaultSubjectsNone = "NONE"

	maxMgmtBytes = 64 << 10
	maxPollQueue = 1024
)

// ServerConfig holds SSF transmitter identity and policy.
type ServerConfig struct {
	Issuer            string
	Audience          string
	KID               string
	Key               *ecdsa.PrivateKey
	Public            *ecdsa.PublicKey
	BearerToken       string
	DefaultSubjects   string
	AllowRemotePush   bool
	MinVerifyInterval time.Duration
	// StatePath keeps streams and undelivered SETs across restarts. The file
	// holds receiver authorization headers, so it is written mode 0600.
	StatePath string
	Now       func() time.Time
}

// Transmitter is an OpenID SSF 1.0 transmitter: discovery, JWKS, stream
// management, verification, RFC 8935 push, and RFC 8936 poll.
type Transmitter struct {
	cfg     ServerConfig
	mu      sync.Mutex
	streams map[string]*stream
	client  *http.Client
}

type stream struct {
	ID              string
	Audience        string
	Delivery        delivery
	EventsRequested []string
	EventsDelivered []string
	Description     string
	Status          string
	Reason          string
	Subjects        []Subject
	Removed         []Subject
	Queue           []queuedSET
	LastVerify      time.Time
	LastActivity    time.Time

	// sending is true while one goroutine drains Queue to a push receiver.
	sending bool
}

type delivery struct {
	Method              string `json:"method"`
	EndpointURL         string `json:"endpoint_url"`
	AuthorizationHeader string `json:"authorization_header,omitempty"`
}

type queuedSET struct {
	JTI   string
	Token string
}

type streamConfig struct {
	StreamID         string    `json:"stream_id,omitempty"`
	Iss              string    `json:"iss,omitempty"`
	Aud              any       `json:"aud,omitempty"`
	EventsSupported  []string  `json:"events_supported,omitempty"`
	EventsRequested  []string  `json:"events_requested,omitempty"`
	EventsDelivered  []string  `json:"events_delivered,omitempty"`
	Delivery         *delivery `json:"delivery,omitempty"`
	Description      string    `json:"description,omitempty"`
	MinVerifySeconds int       `json:"min_verification_interval,omitempty"`
}

// EventsSupported is the CAEP 1.0 set this transmitter can emit, plus SSF control events.
func EventsSupported() []string {
	return []string{
		EventSessionRevoked,
		EventTokenClaimsChange,
		EventVerification,
		EventStreamUpdated,
	}
}

// NewTransmitter validates cfg and returns an empty transmitter.
func NewTransmitter(cfg ServerConfig) (*Transmitter, error) {
	if cfg.Key == nil {
		return nil, fmt.Errorf("signing key is required")
	}
	if cfg.Issuer == "" || cfg.Audience == "" {
		return nil, fmt.Errorf("issuer and audience are required")
	}
	if cfg.BearerToken == "" {
		return nil, fmt.Errorf("bearer token is required")
	}
	if cfg.Public == nil {
		cfg.Public = &cfg.Key.PublicKey
	}
	if cfg.KID == "" {
		cfg.KID = "ttd-demo"
	}
	if cfg.DefaultSubjects == "" {
		cfg.DefaultSubjects = defaultSubjectsAll
	}
	if cfg.DefaultSubjects != defaultSubjectsAll && cfg.DefaultSubjects != defaultSubjectsNone {
		return nil, fmt.Errorf("default_subjects must be ALL or NONE")
	}
	if cfg.MinVerifyInterval <= 0 {
		cfg.MinVerifyInterval = time.Second
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	streams, err := loadStreams(cfg.StatePath)
	if err != nil {
		return nil, err
	}
	return &Transmitter{
		cfg:     cfg,
		streams: streams,
		client: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("redirects are refused")
			},
		},
	}, nil
}

// Handler serves discovery, JWKS, stream management, poll, and local publish.
func (t *Transmitter) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/ssf-configuration", t.handleMetadata)
	mux.HandleFunc("/jwks.json", t.handleJWKS)
	mux.HandleFunc("/ssf/stream", t.auth(t.handleStream))
	mux.HandleFunc("/ssf/status", t.auth(t.handleStatus))
	mux.HandleFunc("/ssf/subjects:add", t.auth(t.handleAddSubject))
	mux.HandleFunc("/ssf/subjects:remove", t.auth(t.handleRemoveSubject))
	mux.HandleFunc("/ssf/verify", t.auth(t.handleVerify))
	mux.HandleFunc("/ssf/poll/", t.auth(t.handlePoll))
	mux.HandleFunc("/ssf/publish", t.auth(t.handlePublish))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

// PublishDetection signs a CAEP SET and queues it on every matching stream, then
// pushes outside the lock so a slow receiver cannot stall the others. A SET that
// a receiver does not accept stays queued for RetryPending, so nil means the SET
// was accepted for delivery, not that every receiver has it.
func (t *Transmitter) PublishDetection(d detect.Detection) error {
	targets, err := t.queueDetection(d)
	for _, id := range targets {
		if drainErr := t.drain(id); drainErr != nil {
			slog.Warn("push delivery failed; SET kept for retry", "stream_id", id, "err", drainErr)
		}
	}
	return err
}

// RetryPending pushes SETs that an earlier delivery left queued.
func (t *Transmitter) RetryPending() {
	t.mu.Lock()
	ids := make([]string, 0, len(t.streams))
	for id, st := range t.streams {
		if len(st.Queue) > 0 && st.Delivery.Method == MethodPush {
			ids = append(ids, id)
		}
	}
	t.mu.Unlock()
	for _, id := range ids {
		if err := t.drain(id); err != nil {
			slog.Warn("push retry failed; SET kept", "stream_id", id, "err", err)
		}
	}
}

// drain pushes a stream's queue in order and stops at the first failure. Only
// one goroutine drains a stream at a time; a SET queued meanwhile is picked up
// by that goroutine's loop.
func (t *Transmitter) drain(id string) error {
	t.mu.Lock()
	st := t.streams[id]
	if st == nil || st.sending {
		t.mu.Unlock()
		return nil
	}
	st.sending = true
	defer func() {
		st.sending = false
		t.saveLocked()
		t.mu.Unlock()
	}()
	for t.streams[id] == st && st.Status == statusEnabled && st.Delivery.Method == MethodPush && len(st.Queue) > 0 {
		item, del := st.Queue[0], st.Delivery
		t.mu.Unlock()
		err := t.push(del, item.Token)
		t.mu.Lock()
		if err != nil {
			return err
		}
		// The cap or a status change may have dropped the item during the push.
		if len(st.Queue) > 0 && st.Queue[0].JTI == item.JTI {
			st.Queue = st.Queue[1:]
		}
	}
	return nil
}

func (t *Transmitter) queueDetection(d detect.Detection) ([]string, error) {
	sub := DetectionSubject(t.cfg.Issuer, d.ActorID, d.SessionID, d.ClientID)
	eventURI, _, err := caepPayload(d)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.saveLocked()
	var targets []string
	var first error
	for id, st := range t.streams {
		if !eventAllowed(st, eventURI) || !subjectAllowed(t.cfg.DefaultSubjects, st, sub) {
			continue
		}
		tok, err := SignDetection(TransmitterConfig{
			Issuer: t.cfg.Issuer, Audience: st.Audience, KID: t.cfg.KID, Key: t.cfg.Key, Now: t.cfg.Now,
		}, d)
		if err != nil {
			return targets, err
		}
		if err := t.enqueueLocked(st, tok); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		targets = append(targets, id)
	}
	return targets, first
}

func (t *Transmitter) handleMetadata(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	base := strings.TrimRight(t.cfg.Issuer, "/")
	meta := map[string]any{
		"spec_version":               "1_0",
		"issuer":                     t.cfg.Issuer,
		"jwks_uri":                   base + "/jwks.json",
		"delivery_methods_supported": []string{MethodPush, MethodPoll},
		"configuration_endpoint":     base + "/ssf/stream",
		"status_endpoint":            base + "/ssf/status",
		"add_subject_endpoint":       base + "/ssf/subjects:add",
		"remove_subject_endpoint":    base + "/ssf/subjects:remove",
		"verification_endpoint":      base + "/ssf/verify",
		"authorization_schemes":      []map[string]string{{"spec_urn": "urn:ietf:rfc:6750"}},
		"default_subjects":           t.cfg.DefaultSubjects,
	}
	writeJSON(w, http.StatusOK, meta)
}

func (t *Transmitter) handleJWKS(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := marshalJWKS(t.cfg.Public, t.cfg.KID)
	if err != nil {
		http.Error(w, "jwks", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (t *Transmitter) handleStream(w http.ResponseWriter, req *http.Request) {
	switch req.Method {
	case http.MethodPost:
		t.createStream(w, req)
	case http.MethodGet:
		t.readStream(w, req)
	case http.MethodPatch:
		t.updateStream(w, req, false)
	case http.MethodPut:
		t.updateStream(w, req, true)
	case http.MethodDelete:
		t.deleteStream(w, req)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (t *Transmitter) createStream(w http.ResponseWriter, req *http.Request) {
	var in streamConfig
	if err := readJSON(req, &in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	del, err := t.resolveDelivery(in.Delivery, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := randomID()
	if err != nil {
		http.Error(w, "id", http.StatusInternalServerError)
		return
	}
	requested := in.EventsRequested
	if len(requested) == 0 {
		requested = []string{EventSessionRevoked, EventTokenClaimsChange}
	}
	st := &stream{
		ID:              id,
		Audience:        t.cfg.Audience,
		Delivery:        del,
		EventsRequested: requested,
		EventsDelivered: intersectEvents(requested),
		Description:     in.Description,
		Status:          statusEnabled,
		LastActivity:    t.cfg.Now(),
	}
	if st.Delivery.Method == MethodPoll {
		st.Delivery.EndpointURL = strings.TrimRight(t.cfg.Issuer, "/") + "/ssf/poll/" + id
	}
	t.mu.Lock()
	t.streams[id] = st
	t.saveLocked()
	created := t.publicConfig(st)
	t.mu.Unlock()
	writeJSON(w, http.StatusCreated, created)
}

func (t *Transmitter) readStream(w http.ResponseWriter, req *http.Request) {
	id := req.URL.Query().Get("stream_id")
	t.mu.Lock()
	defer t.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	if id == "" {
		out := make([]streamConfig, 0, len(t.streams))
		for _, st := range t.streams {
			out = append(out, t.publicConfig(st))
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	st := t.streams[id]
	if st == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	st.LastActivity = t.cfg.Now()
	writeJSON(w, http.StatusOK, t.publicConfig(st))
}

func (t *Transmitter) updateStream(w http.ResponseWriter, req *http.Request, replace bool) {
	var in streamConfig
	if err := readJSON(req, &in); err != nil || in.StreamID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.streams[in.StreamID]
	if st == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if in.Iss != "" && in.Iss != t.cfg.Issuer {
		http.Error(w, "iss mismatch", http.StatusBadRequest)
		return
	}
	if len(in.EventsDelivered) > 0 && !sameStrings(in.EventsDelivered, st.EventsDelivered) {
		http.Error(w, "events_delivered mismatch", http.StatusBadRequest)
		return
	}
	if replace {
		if in.Delivery == nil {
			http.Error(w, "delivery is required", http.StatusBadRequest)
			return
		}
		del, err := t.resolveDelivery(in.Delivery, st.ID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		st.Delivery = del
		st.EventsRequested = in.EventsRequested
		st.Description = in.Description
	} else {
		if in.Delivery != nil {
			del, err := t.resolveDelivery(in.Delivery, st.ID)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			st.Delivery = del
		}
		if in.EventsRequested != nil {
			st.EventsRequested = in.EventsRequested
		}
		if in.Description != "" {
			st.Description = in.Description
		}
	}
	if len(st.EventsRequested) == 0 {
		st.EventsRequested = []string{EventSessionRevoked, EventTokenClaimsChange}
	}
	st.EventsDelivered = intersectEvents(st.EventsRequested)
	if st.Delivery.Method == MethodPoll {
		st.Delivery.EndpointURL = strings.TrimRight(t.cfg.Issuer, "/") + "/ssf/poll/" + st.ID
	}
	st.LastActivity = t.cfg.Now()
	t.saveLocked()
	writeJSON(w, http.StatusOK, t.publicConfig(st))
}

func (t *Transmitter) deleteStream(w http.ResponseWriter, req *http.Request) {
	id := req.URL.Query().Get("stream_id")
	if id == "" {
		http.Error(w, "stream_id is required", http.StatusBadRequest)
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.streams[id] == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	delete(t.streams, id)
	t.saveLocked()
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (t *Transmitter) handleStatus(w http.ResponseWriter, req *http.Request) {
	switch req.Method {
	case http.MethodGet:
		id := req.URL.Query().Get("stream_id")
		t.mu.Lock()
		defer t.mu.Unlock()
		st := t.streams[id]
		if st == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		st.LastActivity = t.cfg.Now()
		writeJSON(w, http.StatusOK, map[string]string{"stream_id": st.ID, "status": st.Status, "reason": st.Reason})
	case http.MethodPost:
		var in struct {
			StreamID string `json:"stream_id"`
			Status   string `json:"status"`
			Reason   string `json:"reason"`
		}
		if err := readJSON(req, &in); err != nil || in.StreamID == "" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if in.Status != statusEnabled && in.Status != statusPaused && in.Status != statusDisabled {
			http.Error(w, "invalid status", http.StatusBadRequest)
			return
		}
		t.mu.Lock()
		st := t.streams[in.StreamID]
		if st == nil {
			t.mu.Unlock()
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		st.Status = in.Status
		st.Reason = in.Reason
		st.LastActivity = t.cfg.Now()
		if in.Status == statusDisabled {
			st.Queue = nil
		}
		t.saveLocked()
		t.mu.Unlock()
		// Resuming sends what was held. drain does nothing unless enabled.
		if err := t.drain(in.StreamID); err != nil {
			slog.Warn("push after resume failed; SETs kept for retry", "stream_id", in.StreamID, "err", err)
		}
		writeJSON(w, http.StatusOK, map[string]string{"stream_id": in.StreamID, "status": in.Status, "reason": in.Reason})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (t *Transmitter) handleAddSubject(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		StreamID string          `json:"stream_id"`
		Subject  json.RawMessage `json:"subject"`
	}
	if err := readJSON(req, &in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	sub, err := ParseSubject(in.Subject)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.streams[in.StreamID]
	if st == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	st.Subjects = appendUnique(st.Subjects, sub)
	st.Removed = removeMatch(st.Removed, sub)
	st.LastActivity = t.cfg.Now()
	t.saveLocked()
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (t *Transmitter) handleRemoveSubject(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		StreamID string          `json:"stream_id"`
		Subject  json.RawMessage `json:"subject"`
	}
	if err := readJSON(req, &in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	sub, err := ParseSubject(in.Subject)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.streams[in.StreamID]
	if st == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	st.Removed = appendUnique(st.Removed, sub)
	st.Subjects = removeMatch(st.Subjects, sub)
	st.LastActivity = t.cfg.Now()
	t.saveLocked()
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (t *Transmitter) handleVerify(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		StreamID string `json:"stream_id"`
		State    string `json:"state"`
	}
	if err := readJSON(req, &in); err != nil || in.StreamID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	t.mu.Lock()
	st := t.streams[in.StreamID]
	if st == nil {
		t.mu.Unlock()
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	now := t.cfg.Now()
	if !st.LastVerify.IsZero() && now.Sub(st.LastVerify) < t.cfg.MinVerifyInterval {
		t.mu.Unlock()
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	st.LastVerify = now
	st.LastActivity = now
	tok, err := t.signControlLocked(st, EventVerification, map[string]any{"state": in.State})
	if err != nil {
		t.mu.Unlock()
		http.Error(w, "sign", http.StatusInternalServerError)
		return
	}
	err = t.enqueueLocked(st, tok)
	t.saveLocked()
	t.mu.Unlock()
	if err == nil {
		err = t.drain(in.StreamID)
	}
	if err != nil {
		http.Error(w, "delivery", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Transmitter) handlePoll(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(req.URL.Path, "/ssf/poll/")
	var in struct {
		MaxEvents         *int           `json:"maxEvents"`
		ReturnImmediately *bool          `json:"returnImmediately"`
		Ack               []string       `json:"ack"`
		SetErrs           map[string]any `json:"setErrs"`
	}
	if err := readJSONAllowEmpty(req, &in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.streams[id]
	if st == nil || st.Delivery.Method != MethodPoll {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	st.LastActivity = t.cfg.Now()
	acked := map[string]struct{}{}
	for _, jti := range in.Ack {
		acked[jti] = struct{}{}
	}
	for jti := range in.SetErrs {
		acked[jti] = struct{}{}
	}
	kept := st.Queue[:0]
	for _, item := range st.Queue {
		if _, ok := acked[item.JTI]; !ok {
			kept = append(kept, item)
		}
	}
	st.Queue = kept
	if len(acked) > 0 {
		t.saveLocked()
	}
	limit := len(st.Queue)
	if in.MaxEvents != nil && *in.MaxEvents < limit {
		limit = *in.MaxEvents
	}
	if limit < 0 {
		limit = 0
	}
	sets := map[string]string{}
	if st.Status == statusEnabled {
		for i := 0; i < limit; i++ {
			sets[st.Queue[i].JTI] = st.Queue[i].Token
		}
	}
	more := st.Status == statusEnabled && len(st.Queue) > limit
	writeJSON(w, http.StatusOK, map[string]any{"sets": sets, "moreAvailable": more})
}

func (t *Transmitter) handlePublish(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var d detect.Detection
	if err := readJSON(req, &d); err != nil || d.RuleID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := t.PublishDetection(d); err != nil {
		http.Error(w, "publish failed", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// enqueueLocked queues a SET for poll, or for drain on a push stream.
func (t *Transmitter) enqueueLocked(st *stream, tok string) error {
	claims, err := Verify(tok, ReceiverConfig{Issuer: t.cfg.Issuer, Audience: st.Audience, Key: t.cfg.Public, Now: t.cfg.Now})
	if err != nil {
		return err
	}
	if st.Status == statusDisabled {
		return nil
	}
	st.Queue = appendCap(st.Queue, queuedSET{JTI: claims.JWTID, Token: tok})
	return nil
}

func (t *Transmitter) signControlLocked(st *stream, eventURI string, payload map[string]any) (string, error) {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sub, err := json.Marshal(Subject{"format": FormatOpaque, "id": st.ID})
	if err != nil {
		return "", err
	}
	return SignClaims(TransmitterConfig{
		Issuer: t.cfg.Issuer, Audience: st.Audience, KID: t.cfg.KID, Key: t.cfg.Key, Now: t.cfg.Now,
	}, Claims{
		Issuer:    t.cfg.Issuer,
		Audience:  st.Audience,
		SubjectID: sub,
		Events:    map[string]json.RawMessage{eventURI: rawPayload},
	})
}

func (t *Transmitter) resolveDelivery(in *delivery, streamID string) (delivery, error) {
	if in == nil || in.Method == "" || in.Method == MethodPoll {
		return delivery{Method: MethodPoll, EndpointURL: strings.TrimRight(t.cfg.Issuer, "/") + "/ssf/poll/" + streamID}, nil
	}
	if in.Method != MethodPush {
		return delivery{}, fmt.Errorf("unsupported delivery method")
	}
	if in.EndpointURL == "" {
		return delivery{}, fmt.Errorf("endpoint_url is required for push")
	}
	if err := t.checkPushURL(in.EndpointURL); err != nil {
		return delivery{}, err
	}
	return delivery{Method: MethodPush, EndpointURL: in.EndpointURL, AuthorizationHeader: in.AuthorizationHeader}, nil
}

func (t *Transmitter) checkPushURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("endpoint_url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("endpoint_url must be http or https")
	}
	if t.cfg.AllowRemotePush {
		return nil
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return fmt.Errorf("push endpoint must be loopback")
	}
	return nil
}

func (t *Transmitter) push(del delivery, tok string) error {
	if err := t.checkPushURL(del.EndpointURL); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, del.EndpointURL, strings.NewReader(tok))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/secevent+jwt")
	req.Header.Set("Accept", "application/json")
	if del.AuthorizationHeader != "" {
		req.Header.Set("Authorization", del.AuthorizationHeader)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("receiver status %d", resp.StatusCode)
	}
	return nil
}

func (t *Transmitter) publicConfig(st *stream) streamConfig {
	interval := int(t.cfg.MinVerifyInterval.Seconds())
	if interval < 1 {
		interval = 1
	}
	return streamConfig{
		StreamID:         st.ID,
		Iss:              t.cfg.Issuer,
		Aud:              st.Audience,
		EventsSupported:  EventsSupported(),
		EventsRequested:  st.EventsRequested,
		EventsDelivered:  st.EventsDelivered,
		Delivery:         &delivery{Method: st.Delivery.Method, EndpointURL: st.Delivery.EndpointURL},
		Description:      st.Description,
		MinVerifySeconds: interval,
	}
}

func (t *Transmitter) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		got := req.Header.Get("Authorization")
		want := "Bearer " + t.cfg.BearerToken
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ssf"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, req)
	}
}

func intersectEvents(requested []string) []string {
	supported := map[string]struct{}{}
	for _, e := range EventsSupported() {
		supported[e] = struct{}{}
	}
	var out []string
	seen := map[string]struct{}{}
	for _, e := range requested {
		if _, ok := supported[e]; !ok {
			continue
		}
		if e == EventVerification || e == EventStreamUpdated {
			continue
		}
		if _, dup := seen[e]; dup {
			continue
		}
		seen[e] = struct{}{}
		out = append(out, e)
	}
	return out
}

func eventAllowed(st *stream, eventURI string) bool {
	if eventURI == EventVerification || eventURI == EventStreamUpdated {
		return true
	}
	for _, e := range st.EventsDelivered {
		if e == eventURI {
			return true
		}
	}
	return false
}

func subjectAllowed(defaults string, st *stream, sub Subject) bool {
	for _, removed := range st.Removed {
		if Match(removed, sub) {
			return false
		}
	}
	if defaults == defaultSubjectsAll {
		return true
	}
	for _, added := range st.Subjects {
		if Match(added, sub) {
			return true
		}
	}
	return false
}

func appendUnique(list []Subject, sub Subject) []Subject {
	for _, existing := range list {
		if existing.Equal(sub) {
			return list
		}
	}
	return append(list, sub)
}

func removeMatch(list []Subject, sub Subject) []Subject {
	out := list[:0]
	for _, existing := range list {
		if !existing.Equal(sub) {
			out = append(out, existing)
		}
	}
	return out
}

func appendCap(q []queuedSET, item queuedSET) []queuedSET {
	q = append(q, item)
	if len(q) > maxPollQueue {
		q = q[len(q)-maxPollQueue:]
	}
	return q
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func readJSON(req *http.Request, dst any) error {
	defer func() { _ = req.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(req.Body, maxMgmtBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxMgmtBytes {
		return fmt.Errorf("body too large")
	}
	if len(body) == 0 {
		return fmt.Errorf("empty body")
	}
	return json.Unmarshal(body, dst)
}

func readJSONAllowEmpty(req *http.Request, dst any) error {
	defer func() { _ = req.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(req.Body, maxMgmtBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxMgmtBytes {
		return fmt.Errorf("body too large")
	}
	if len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ListenAndServeTransmitter binds addr. Loopback is required unless allowNonLoopback.
func ListenAndServeTransmitter(addr string, handler http.Handler, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen addr: %w", err)
	}
	if !allowNonLoopback && host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return fmt.Errorf("refusing to bind %s; use a loopback address", addr)
	}
	return ListenAndServe(addr, handler, allowNonLoopback)
}

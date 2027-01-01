package ssf

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const maxSETBytes = 64 << 10

// Push posts a compact SET. The demo receiver is loopback-only, so non-loopback
// hosts are rejected to keep a mis-set --receiver from becoming an SSRF.
func Push(client *http.Client, receiverURL, token string) error {
	u, err := url.Parse(receiverURL)
	if err != nil {
		return fmt.Errorf("receiver url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("receiver url must be http or https")
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return fmt.Errorf("receiver host must be loopback")
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	req, err := http.NewRequest(http.MethodPost, receiverURL, strings.NewReader(token))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/secevent+jwt")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("push SET: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("receiver status %d", resp.StatusCode)
	}
	return nil
}

// Receiver is a local SSF push endpoint for the demo.
type Receiver struct {
	cfg    ReceiverConfig
	mu     sync.Mutex
	seen   map[string]time.Time
	events []Received
}

// Received is a verified SET kept for the demo listing.
type Received struct {
	JTI    string `json:"jti"`
	Claims Claims `json:"claims"`
}

// NewReceiver starts with an empty jti cache.
func NewReceiver(cfg ReceiverConfig) *Receiver {
	return &Receiver{cfg: cfg, seen: make(map[string]time.Time)}
}

// Handler serves /healthz and /events.
func (r *Receiver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/events", r.handleEvents)
	return mux
}

func (r *Receiver) handleEvents(w http.ResponseWriter, req *http.Request) {
	switch req.Method {
	case http.MethodGet:
		r.mu.Lock()
		defer r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.events)
	case http.MethodPost:
		r.handlePush(w, req)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (r *Receiver) handlePush(w http.ResponseWriter, req *http.Request) {
	ct := req.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(ct, "application/secevent+jwt") && !strings.HasPrefix(ct, "application/jwt") {
		http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxSETBytes+1))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	if len(body) > maxSETBytes {
		http.Error(w, "SET too large", http.StatusRequestEntityTooLarge)
		return
	}
	token := strings.TrimSpace(string(body))
	claims, err := Verify(token, r.cfg)
	if err != nil {
		writeSETError(w, "invalid_request", "SET failed validation")
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked()
	// RFC 8935 §2: a duplicate delivery is acknowledged the same way as the first.
	if _, dup := r.seen[claims.JWTID]; !dup {
		r.seen[claims.JWTID] = time.Now().UTC()
		r.events = append(r.events, Received{JTI: claims.JWTID, Claims: claims})
	}
	w.WriteHeader(http.StatusAccepted)
}

func writeSETError(w http.ResponseWriter, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Language", "en")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"err": code, "description": desc})
}

func (r *Receiver) pruneLocked() {
	cutoff := time.Now().UTC().Add(-1 * time.Hour)
	for id, ts := range r.seen {
		if ts.Before(cutoff) {
			delete(r.seen, id)
		}
	}
	if len(r.events) > 10_000 {
		r.events = r.events[len(r.events)-10_000:]
	}
}

// ListenAndServe starts the receiver on addr. Loopback addresses are required
// unless allowNonLoopback is set.
func ListenAndServe(addr string, handler http.Handler, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen addr: %w", err)
	}
	if !allowNonLoopback && host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return fmt.Errorf("refusing to bind %s; use a loopback address", addr)
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	return srv.ListenAndServe()
}

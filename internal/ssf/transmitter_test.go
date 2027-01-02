package ssf

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/detect"
)

func testTransmitter(t *testing.T) (*Transmitter, *KeyPair) {
	t.Helper()
	kp, err := GenerateKey("ttd-demo")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := NewTransmitter(ServerConfig{
		Issuer:            "https://issuer.example",
		Audience:          "https://aud.example",
		KID:               kp.KID,
		Key:               kp.Private,
		BearerToken:       "test-token",
		MinVerifyInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return tr, kp
}

func authReq(method, url, token string, body []byte) *http.Request {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		panic(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func TestMetadataAndJWKS(t *testing.T) {
	t.Parallel()
	tr, kp := testTransmitter(t)
	srv := httptest.NewServer(tr.Handler())
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/.well-known/ssf-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var meta map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if meta["spec_version"] != "1_0" || meta["issuer"] != "https://issuer.example" {
		t.Fatalf("%v", meta)
	}

	resp2, err := srv.Client().Get(srv.URL + "/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp2.Body.Close() }()
	var set JWKS
	if err := json.NewDecoder(resp2.Body).Decode(&set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 {
		t.Fatal(set)
	}
	pub, err := ParseJWK(set.Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(&kp.Private.PublicKey) {
		t.Fatal("jwks key mismatch")
	}
}

func TestStreamCRUD(t *testing.T) {
	t.Parallel()
	tr, _ := testTransmitter(t)
	srv := httptest.NewServer(tr.Handler())
	defer srv.Close()

	createBody, err := os.ReadFile(filepath.Join("testdata", "stream-create-poll.json"))
	if err != nil {
		t.Fatal(err)
	}
	req := authReq(http.MethodPost, srv.URL+"/ssf/stream", "test-token", createBody)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status %d", resp.StatusCode)
	}
	var created streamConfig
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if created.StreamID == "" || created.Iss != "https://issuer.example" {
		t.Fatalf("%+v", created)
	}
	if created.Delivery == nil || created.Delivery.Method != MethodPoll {
		t.Fatalf("%+v", created.Delivery)
	}

	req = authReq(http.MethodGet, srv.URL+"/ssf/stream?stream_id="+created.StreamID, "test-token", nil)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read status %d", resp.StatusCode)
	}

	patch, _ := json.Marshal(map[string]any{
		"stream_id":   created.StreamID,
		"description": "updated",
		"events_requested": []string{
			EventSessionRevoked,
			EventTokenClaimsChange,
		},
	})
	req = authReq(http.MethodPatch, srv.URL+"/ssf/stream", "test-token", patch)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch status %d", resp.StatusCode)
	}
	var updated streamConfig
	if err := json.NewDecoder(resp.Body).Decode(&updated); err != nil {
		t.Fatal(err)
	}
	if updated.Description != "updated" {
		t.Fatalf("%+v", updated)
	}

	req = authReq(http.MethodDelete, srv.URL+"/ssf/stream?stream_id="+created.StreamID, "test-token", nil)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status %d", resp.StatusCode)
	}
}

func TestStreamAuthRequired(t *testing.T) {
	t.Parallel()
	tr, _ := testTransmitter(t)
	srv := httptest.NewServer(tr.Handler())
	defer srv.Close()
	req := authReq(http.MethodGet, srv.URL+"/ssf/stream", "", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestPollDeliveryAndAck(t *testing.T) {
	t.Parallel()
	tr, kp := testTransmitter(t)
	srv := httptest.NewServer(tr.Handler())
	defer srv.Close()

	req := authReq(http.MethodPost, srv.URL+"/ssf/stream", "test-token", []byte(`{"description":"poll"}`))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var created streamConfig
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}

	if err := tr.PublishDetection(testDetection()); err != nil {
		t.Fatal(err)
	}

	pollBody := []byte(`{"returnImmediately":true}`)
	req = authReq(http.MethodPost, srv.URL+"/ssf/poll/"+created.StreamID, "test-token", pollBody)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var poll struct {
		Sets map[string]string `json:"sets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&poll); err != nil {
		t.Fatal(err)
	}
	if len(poll.Sets) != 1 {
		t.Fatalf("sets=%v", poll.Sets)
	}
	var jti, tok string
	for id, raw := range poll.Sets {
		jti, tok = id, raw
	}
	claims, err := Verify(tok, ReceiverConfig{Issuer: "https://issuer.example", Audience: "https://aud.example", Key: &kp.Private.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if claims.JWTID != jti {
		t.Fatal(claims.JWTID)
	}
	if _, ok := claims.Events[EventSessionRevoked]; !ok {
		t.Fatal(claims.Events)
	}

	ack, _ := json.Marshal(map[string]any{"ack": []string{jti}, "maxEvents": 0, "returnImmediately": true})
	req = authReq(http.MethodPost, srv.URL+"/ssf/poll/"+created.StreamID, "test-token", ack)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var after struct {
		Sets map[string]string `json:"sets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&after); err != nil {
		t.Fatal(err)
	}
	if len(after.Sets) != 0 {
		t.Fatalf("acked set still queued: %v", after.Sets)
	}
}

func TestPushDeliveryAndVerification(t *testing.T) {
	t.Parallel()
	tr, kp := testTransmitter(t)
	rx := NewReceiver(ReceiverConfig{Issuer: "https://issuer.example", Audience: "https://aud.example", Key: &kp.Private.PublicKey})
	rxSrv := httptest.NewServer(rx.Handler())
	defer rxSrv.Close()
	txSrv := httptest.NewServer(tr.Handler())
	defer txSrv.Close()

	create, _ := json.Marshal(map[string]any{
		"delivery": map[string]string{
			"method":       MethodPush,
			"endpoint_url": rxSrv.URL + "/events",
		},
		"events_requested": []string{EventSessionRevoked, EventTokenClaimsChange},
	})
	req := authReq(http.MethodPost, txSrv.URL+"/ssf/stream", "test-token", create)
	resp, err := txSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create %d %s", resp.StatusCode, body)
	}
	var created streamConfig
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}

	verify, _ := json.Marshal(map[string]string{"stream_id": created.StreamID, "state": "abc"})
	req = authReq(http.MethodPost, txSrv.URL+"/ssf/verify", "test-token", verify)
	resp, err = txSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("verify status %d", resp.StatusCode)
	}

	if err := tr.PublishDetection(detect.Detection{
		RuleID: detect.IDRefreshReuse, Severity: detect.SeverityCritical,
		Timestamp: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		EventID:   "evt-1", ActorID: "user-1", ClientID: "app-web", SessionID: "sess-1",
		Summary: "retired refresh token presented", SubjectType: "family", SubjectID: "fam-1",
	}); err != nil {
		t.Fatal(err)
	}

	list, err := rxSrv.Client().Get(rxSrv.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = list.Body.Close() }()
	var events []Received
	if err := json.NewDecoder(list.Body).Decode(&events); err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 {
		t.Fatalf("got %d events", len(events))
	}
	foundVerify, foundRevoke := false, false
	for _, ev := range events {
		if _, ok := ev.Claims.Events[EventVerification]; ok {
			foundVerify = true
			var payload map[string]any
			_ = json.Unmarshal(ev.Claims.Events[EventVerification], &payload)
			if payload["state"] != "abc" {
				t.Fatalf("state %v", payload)
			}
		}
		if _, ok := ev.Claims.Events[EventSessionRevoked]; ok {
			foundRevoke = true
		}
	}
	if !foundVerify || !foundRevoke {
		t.Fatalf("verify=%v revoke=%v events=%d", foundVerify, foundRevoke, len(events))
	}
}

func TestAddRemoveSubject(t *testing.T) {
	t.Parallel()
	tr, _ := testTransmitter(t)
	tr.cfg.DefaultSubjects = defaultSubjectsNone
	srv := httptest.NewServer(tr.Handler())
	defer srv.Close()

	req := authReq(http.MethodPost, srv.URL+"/ssf/stream", "test-token", []byte(`{}`))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var created streamConfig
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}

	if err := tr.PublishDetection(testDetection()); err != nil {
		t.Fatal(err)
	}
	poll := func() int {
		req := authReq(http.MethodPost, srv.URL+"/ssf/poll/"+created.StreamID, "test-token", []byte(`{"returnImmediately":true}`))
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out struct {
			Sets map[string]string `json:"sets"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return len(out.Sets)
	}
	if poll() != 0 {
		t.Fatal("NONE stream delivered before add")
	}

	sub := DetectionSubject("https://issuer.example", "user-1", "sess-1", "app-web")
	add, _ := json.Marshal(map[string]any{"stream_id": created.StreamID, "subject": sub, "verified": true})
	req = authReq(http.MethodPost, srv.URL+"/ssf/subjects:add", "test-token", add)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("add status %d", resp.StatusCode)
	}
	if err := tr.PublishDetection(testDetection()); err != nil {
		t.Fatal(err)
	}
	if poll() != 1 {
		t.Fatal("expected delivery after add")
	}
}

func TestPushRejectsNonLoopbackEndpoint(t *testing.T) {
	t.Parallel()
	tr, _ := testTransmitter(t)
	srv := httptest.NewServer(tr.Handler())
	defer srv.Close()
	create, _ := json.Marshal(map[string]any{
		"delivery": map[string]string{"method": MethodPush, "endpoint_url": "https://receiver.example/events"},
	})
	req := authReq(http.MethodPost, srv.URL+"/ssf/stream", "test-token", create)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

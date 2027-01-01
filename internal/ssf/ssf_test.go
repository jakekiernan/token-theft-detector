package ssf

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/detect"
)

func testDetection() detect.Detection {
	return detect.Detection{
		RuleID:      detect.IDRefreshReuse,
		Severity:    detect.SeverityCritical,
		Timestamp:   time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		EventID:     "evt-1",
		ActorID:     "user-1",
		ClientID:    "app-web",
		SessionID:   "sess-1",
		FamilyID:    "fam-1",
		Summary:     "retired refresh token presented",
		SubjectType: "family",
		SubjectID:   "fam-1",
	}
}

func TestSignAndVerify(t *testing.T) {
	t.Parallel()
	kp, err := GenerateKey("ttd-demo")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := SignDetection(TransmitterConfig{
		Issuer:   "https://issuer.example",
		Audience: "https://aud.example",
		KID:      kp.KID,
		Key:      kp.Private,
	}, testDetection())
	if err != nil {
		t.Fatal(err)
	}
	claims, err := Verify(tok, ReceiverConfig{
		Issuer:   "https://issuer.example",
		Audience: "https://aud.example",
		Key:      &kp.Private.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := claims.Events[EventSessionRevoked]; !ok {
		t.Fatalf("expected session-revoked, got %#v", claims.Events)
	}
}

func TestMintBurstMapsToTokenClaimsChange(t *testing.T) {
	t.Parallel()
	kp, err := GenerateKey("k")
	if err != nil {
		t.Fatal(err)
	}
	d := testDetection()
	d.RuleID = detect.IDMintBurst
	tok, err := SignDetection(TransmitterConfig{
		Issuer: "https://issuer.example", Audience: "https://aud.example", Key: kp.Private,
	}, d)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := Verify(tok, ReceiverConfig{Issuer: "https://issuer.example", Audience: "https://aud.example", Key: &kp.Private.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := claims.Events[EventTokenClaimsChange]
	if !ok {
		t.Fatal("expected token-claims-change")
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["claims"] == nil {
		t.Fatal("claims required for token-claims-change")
	}
}

func TestRejectAlgNoneAndWrongKey(t *testing.T) {
	t.Parallel()
	kp, err := GenerateKey("k")
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKey("k2")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := SignDetection(TransmitterConfig{
		Issuer: "https://issuer.example", Audience: "https://aud.example", Key: kp.Private,
	}, testDetection())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(tok, ReceiverConfig{Key: &other.Private.PublicKey, Issuer: "https://issuer.example", Audience: "https://aud.example"}); err == nil {
		t.Fatal("wrong key must fail")
	}

	parts := strings.Split(tok, ".")
	noneHeader := b64([]byte(`{"alg":"none","typ":"secevent+jwt"}`))
	noneTok := noneHeader + "." + parts[1] + "."
	if _, err := Verify(noneTok, ReceiverConfig{Key: &kp.Private.PublicKey}); err == nil {
		t.Fatal("alg=none must fail")
	}

	badTyp := b64([]byte(`{"alg":"ES256","typ":"JWT"}`))
	// signature will not match; still must not accept
	if _, err := Verify(badTyp+"."+parts[1]+"."+parts[2], ReceiverConfig{Key: &kp.Private.PublicKey}); err == nil {
		t.Fatal("wrong typ must fail")
	}
}

func TestReceiverPushAndReplay(t *testing.T) {
	t.Parallel()
	kp, err := GenerateKey("k")
	if err != nil {
		t.Fatal(err)
	}
	rx := NewReceiver(ReceiverConfig{
		Issuer: "https://issuer.example", Audience: "https://aud.example", Key: &kp.Private.PublicKey,
	})
	srv := httptest.NewServer(rx.Handler())
	defer srv.Close()

	tok, err := SignDetection(TransmitterConfig{
		Issuer: "https://issuer.example", Audience: "https://aud.example", Key: kp.Private,
	}, testDetection())
	if err != nil {
		t.Fatal(err)
	}
	if err := Push(srv.Client(), srv.URL+"/events", tok); err != nil {
		t.Fatal(err)
	}
	if err := Push(srv.Client(), srv.URL+"/events", tok); err == nil {
		t.Fatal("replayed jti must fail")
	}

	resp, err := srv.Client().Get(srv.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "session-revoked") {
		t.Fatalf("listing missing event: %s", body)
	}
}

func TestReceiverRejectsHugeBody(t *testing.T) {
	t.Parallel()
	kp, err := GenerateKey("k")
	if err != nil {
		t.Fatal(err)
	}
	rx := NewReceiver(ReceiverConfig{Key: &kp.Private.PublicKey})
	srv := httptest.NewServer(rx.Handler())
	defer srv.Close()
	resp, err := srv.Client().Post(srv.URL+"/events", "application/secevent+jwt", strings.NewReader(strings.Repeat("a", maxSETBytes+10)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestListenRefusesNonLoopback(t *testing.T) {
	t.Parallel()
	err := ListenAndServe("0.0.0.0:0", http.NewServeMux(), false)
	if err == nil {
		t.Fatal("expected refuse")
	}
}

package adapter

import (
	"strings"
	"testing"
)

func TestUnsupportedOktaAndEntraTypes(t *testing.T) {
	t.Parallel()
	_, err := ParseLine([]byte(`{"uuid":"1","published":"2026-06-01T12:00:00Z","eventType":"user.account.lock","actor":{"id":"u"},"outcome":{"result":"SUCCESS"}}`), FormatOkta)
	if err == nil {
		t.Fatal("expected unsupported okta type")
	}
	_, err = ParseLine([]byte(`{"id":"1","createdDateTime":"2026-06-01T12:00:00Z","userId":"u","appId":"a","eventType":"not_a_type"}`), FormatEntra)
	if err == nil {
		t.Fatal("expected unsupported entra type")
	}
}

func TestOktaGrantFallbackAndFailure(t *testing.T) {
	t.Parallel()
	line := `{"uuid":"g1","published":"2026-06-01T12:00:00Z","eventType":"app.oauth2.token.grant","actor":{"id":"u1"},"client":{"ipAddress":"192.0.2.1"},"outcome":{"result":"FAILURE"},"debugContext":{"debugData":{"clientId":"app","grantType":"refresh_token","tokenFamilyId":"f","refreshTokenId":"r"}}}`
	ev, err := ParseLine([]byte(line), FormatOkta)
	if err != nil {
		t.Fatal(err)
	}
	if ev.EventType != "token_refresh" || ev.Outcome != "failure" {
		t.Fatalf("%+v", ev)
	}
}

func TestEmptyAndUnknownNormalizedField(t *testing.T) {
	t.Parallel()
	res, err := Parse(strings.NewReader("\n{\"event_id\":\"e1\",\"timestamp\":\"2026-06-01T12:00:00Z\",\"source\":\"normalized\",\"event_type\":\"session_start\",\"outcome\":\"success\",\"actor_id\":\"u\",\"client_id\":\"c\",\"extra\":1}\n"), FormatNormalized)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 1 {
		t.Fatalf("expected unknown field rejection, got %#v", res)
	}
}

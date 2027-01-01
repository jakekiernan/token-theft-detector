package adapter

import (
	"strings"
	"testing"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

func TestParseNormalizedAndRejectMalformed(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		`{"event_id":"e1","timestamp":"2026-06-01T12:00:00Z","source":"normalized","event_type":"session_start","outcome":"success","actor_id":"u1","client_id":"app"}`,
		`{not json`,
		`{"event_id":"e2","timestamp":"2026-06-01T12:01:00Z","source":"normalized","event_type":"session_start","outcome":"success","actor_id":"u1"}`,
		``,
	}, "\n")
	res, err := Parse(strings.NewReader(input), FormatNormalized)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events=%d", len(res.Events))
	}
	if len(res.Errors) != 2 {
		t.Fatalf("errors=%d %#v", len(res.Errors), res.Errors)
	}
}

func TestParseOkta(t *testing.T) {
	t.Parallel()
	line := `{
	  "uuid":"okta-1",
	  "published":"2026-06-01T12:00:00.000Z",
	  "eventType":"app.oauth2.token.grant.refresh_token",
	  "actor":{"id":"00u1","alternateId":"user@examplecorp.com","type":"User"},
	  "client":{"ipAddress":"192.0.2.10","device":"Computer","userAgent":{"rawUserAgent":"Mozilla/5.0"},
	    "geographicalContext":{"city":"New York","country":"US","geolocation":{"lat":40.7,"lon":-74.0}}},
	  "authenticationContext":{"externalSessionId":"sess-1"},
	  "outcome":{"result":"SUCCESS"},
	  "securityContext":{"asNumber":7922},
	  "debugContext":{"debugData":{"clientId":"app-web","tokenFamilyId":"fam-1","refreshTokenId":"rt-2","parentRefreshTokenId":"rt-1","deviceId":"dev-1"}},
	  "target":[{"id":"app-web","type":"AppInstance"}]
	}`
	ev, err := ParseLine([]byte(line), FormatOkta)
	if err != nil {
		t.Fatal(err)
	}
	if err := ev.Validate(); err != nil {
		t.Fatal(err)
	}
	if ev.EventType != schema.EventTokenRefresh || ev.RefreshTokenID != "rt-2" || ev.ParentRefreshTokenID != "rt-1" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if ev.ASN != 7922 || ev.SessionID != "sess-1" {
		t.Fatalf("network/session: %+v", ev)
	}
}

func TestParseEntra(t *testing.T) {
	t.Parallel()
	line := `{
	  "id":"entra-1",
	  "createdDateTime":"2026-06-01T12:00:00Z",
	  "userId":"user-1",
	  "appId":"app-web",
	  "ipAddress":"192.0.2.10",
	  "userAgent":"Mozilla/5.0",
	  "sessionId":"sess-1",
	  "incomingTokenType":"refreshToken",
	  "isInteractive":false,
	  "autonomousSystemNumber":7922,
	  "refreshTokenId":"rt-2",
	  "parentRefreshTokenId":"rt-1",
	  "tokenFamilyId":"fam-1",
	  "eventType":"token_refresh",
	  "deviceDetail":{"deviceId":"dev-1","browser":"Chrome","operatingSystem":"macOS"},
	  "location":{"city":"New York","countryOrRegion":"US","geoCoordinates":{"latitude":40.7,"longitude":-74.0}},
	  "status":{"errorCode":0}
	}`
	ev, err := ParseLine([]byte(line), FormatEntra)
	if err != nil {
		t.Fatal(err)
	}
	if err := ev.Validate(); err != nil {
		t.Fatal(err)
	}
	if ev.Source != schema.SourceEntra || ev.EventType != schema.EventTokenRefresh {
		t.Fatalf("unexpected: %+v", ev)
	}
}

func TestUnknownFormat(t *testing.T) {
	t.Parallel()
	_, err := Parse(strings.NewReader("{}"), Format("syslog"))
	if err == nil {
		t.Fatal("expected error")
	}
}

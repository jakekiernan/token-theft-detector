package ssf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSubjectFormats(t *testing.T) {
	t.Parallel()
	cases := []string{
		`{"format":"account","uri":"acct:user@example.com"}`,
		`{"format":"email","email":"user@example.com"}`,
		`{"format":"iss_sub","iss":"https://issuer.example","sub":"user-1"}`,
		`{"format":"opaque","id":"abc"}`,
		`{"format":"phone_number","phone_number":"+12065550100"}`,
		`{"format":"did","url":"did:example:123"}`,
		`{"format":"uri","uri":"https://example.com/u/1"}`,
		`{"format":"jwt_id","iss":"https://issuer.example","jti":"tok-1"}`,
		`{"format":"saml_assertion_id","issuer":"https://idp.example","assertion_id":"_a1"}`,
		`{"format":"ip-addresses","ip-addresses":["192.0.2.10"]}`,
		`{"format":"complex","user":{"format":"iss_sub","iss":"https://issuer.example","sub":"user-1"},"session":{"format":"opaque","id":"sess-1"}}`,
	}
	for _, raw := range cases {
		if _, err := ParseSubject([]byte(raw)); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestSubjectRejects(t *testing.T) {
	t.Parallel()
	bads := []string{
		`{}`,
		`{"format":"email"}`,
		`{"format":"opaque","id":""}`,
		`{"format":"phone_number","phone_number":"2065550100"}`,
		`{"format":"complex"}`,
		`{"format":"nope","id":"x"}`,
	}
	for _, raw := range bads {
		if _, err := ParseSubject([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestComplexMatchWildcard(t *testing.T) {
	t.Parallel()
	added, err := ParseSubject([]byte(`{"format":"complex","user":{"format":"email","email":"jdoe@example.com"}}`))
	if err != nil {
		t.Fatal(err)
	}
	event, err := ParseSubject([]byte(`{"format":"complex","user":{"format":"email","email":"jdoe@example.com"},"session":{"format":"opaque","id":"s1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !Match(added, event) {
		t.Fatal("missing member should match as wildcard")
	}
	other, err := ParseSubject([]byte(`{"format":"complex","user":{"format":"email","email":"other@example.com"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if Match(added, other) {
		t.Fatal("different user matched")
	}
}

func TestSubjectFixture(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("testdata", "complex-subject.json"))
	if err != nil {
		t.Fatal(err)
	}
	sub, err := ParseSubject(raw)
	if err != nil {
		t.Fatal(err)
	}
	if sub["format"] != FormatComplex {
		t.Fatal(sub)
	}
	round, _ := json.Marshal(sub)
	if _, err := ParseSubject(round); err != nil {
		t.Fatal(err)
	}
}

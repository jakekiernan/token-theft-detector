package schema

import (
	"testing"
	"time"
)

func validEvent() Event {
	return Event{
		EventID:   "evt-1",
		Timestamp: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		Source:    SourceNormalized,
		EventType: EventSessionStart,
		Outcome:   OutcomeSuccess,
		ActorID:   "user-1",
		ClientID:  "app-web",
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	lat, lon := 40.7, -74.0
	badLat := 120.0

	tests := []struct {
		name    string
		mutate  func(*Event)
		wantErr bool
	}{
		{name: "ok", mutate: func(*Event) {}},
		{name: "missing id", mutate: func(e *Event) { e.EventID = "" }, wantErr: true},
		{name: "zero time", mutate: func(e *Event) { e.Timestamp = time.Time{} }, wantErr: true},
		{name: "bad source", mutate: func(e *Event) { e.Source = "other" }, wantErr: true},
		{name: "bad type", mutate: func(e *Event) { e.EventType = "nope" }, wantErr: true},
		{name: "bad outcome", mutate: func(e *Event) { e.Outcome = "maybe" }, wantErr: true},
		{name: "lat without lon", mutate: func(e *Event) { e.Lat = &lat }, wantErr: true},
		{name: "geo ok", mutate: func(e *Event) { e.Lat, e.Lon = &lat, &lon }},
		{name: "geo range", mutate: func(e *Event) { e.Lat, e.Lon = &badLat, &lon }, wantErr: true},
		{name: "nul actor", mutate: func(e *Event) { e.ActorID = "a\x00b" }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev := validEvent()
			tt.mutate(&ev)
			err := ev.Validate()
			if tt.wantErr && err == nil {
				t.Fatal("expected error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

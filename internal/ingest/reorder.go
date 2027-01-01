// Package ingest runs batch files and streaming JSONL through the engine.
package ingest

import (
	"sort"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

// Reorder is a bounded lateness buffer. Events older than the watermark are
// released in timestamp order. When the buffer is full, the oldest event is
// released even if it is still inside the lateness window.
type Reorder struct {
	lateness time.Duration
	max      int
	maxSeen  time.Time
	buf      []schema.Event
	Dropped  int
}

// NewReorder builds a lateness buffer. Non-positive arguments use the defaults.
func NewReorder(lateness time.Duration, maxEvents int) *Reorder {
	if lateness <= 0 {
		lateness = 2 * time.Minute
	}
	if maxEvents <= 0 {
		maxEvents = 10_000
	}
	return &Reorder{lateness: lateness, max: maxEvents}
}

// Push adds an event and returns events that are ready to process.
func (r *Reorder) Push(ev schema.Event) []schema.Event {
	if ev.Timestamp.After(r.maxSeen) {
		r.maxSeen = ev.Timestamp
	}
	r.buf = append(r.buf, ev)
	var ready []schema.Event
	if len(r.buf) > r.max {
		ready = append(ready, r.releaseOldest()...)
		r.Dropped++
	}
	ready = append(ready, r.releaseReady()...)
	return ready
}

// Flush releases every buffered event in timestamp order.
func (r *Reorder) Flush() []schema.Event {
	sort.SliceStable(r.buf, func(i, j int) bool {
		if r.buf[i].Timestamp.Equal(r.buf[j].Timestamp) {
			return r.buf[i].EventID < r.buf[j].EventID
		}
		return r.buf[i].Timestamp.Before(r.buf[j].Timestamp)
	})
	out := r.buf
	r.buf = nil
	return out
}

func (r *Reorder) releaseReady() []schema.Event {
	if r.maxSeen.IsZero() {
		return nil
	}
	watermark := r.maxSeen.Add(-r.lateness)
	var ready, keep []schema.Event
	for _, ev := range r.buf {
		if !ev.Timestamp.After(watermark) {
			ready = append(ready, ev)
		} else {
			keep = append(keep, ev)
		}
	}
	r.buf = keep
	sort.SliceStable(ready, func(i, j int) bool {
		if ready[i].Timestamp.Equal(ready[j].Timestamp) {
			return ready[i].EventID < ready[j].EventID
		}
		return ready[i].Timestamp.Before(ready[j].Timestamp)
	})
	return ready
}

func (r *Reorder) releaseOldest() []schema.Event {
	if len(r.buf) == 0 {
		return nil
	}
	oldest := 0
	for i := 1; i < len(r.buf); i++ {
		if r.buf[i].Timestamp.Before(r.buf[oldest].Timestamp) {
			oldest = i
		}
	}
	ev := r.buf[oldest]
	r.buf = append(r.buf[:oldest], r.buf[oldest+1:]...)
	return []schema.Event{ev}
}

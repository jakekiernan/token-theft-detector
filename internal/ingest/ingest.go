package ingest

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/jakekiernan/token-theft-detector/internal/adapter"
	"github.com/jakekiernan/token-theft-detector/internal/detect"
	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

// RunResult is one detection pass.
type RunResult struct {
	Detections []detect.Detection
	Events     int
	Errors     []adapter.ParseError
	Stats      detect.Stats
}

// Batch parses a file, sorts by timestamp, and runs the engine.
func Batch(path string, format adapter.Format, engine *detect.Engine) (RunResult, error) {
	f, err := os.Open(path) //nolint:gosec // path is an operator-supplied CLI argument
	if err != nil {
		return RunResult{}, fmt.Errorf("open input: %w", err)
	}
	defer func() { _ = f.Close() }()
	return BatchReader(f, format, engine)
}

// BatchReader parses JSONL, sorts by timestamp then event ID, and runs the engine.
func BatchReader(r io.Reader, format adapter.Format, engine *detect.Engine) (RunResult, error) {
	parsed, err := adapter.Parse(r, format)
	if err != nil {
		return RunResult{}, err
	}
	// Input is sorted below, so only the process clock matters for skew. The
	// watermark check would drop everything after a quiet day in the log.
	engine.EnableWallClock()
	events := parsed.Events
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].Timestamp.Equal(events[j].Timestamp) {
			return events[i].EventID < events[j].EventID
		}
		return events[i].Timestamp.Before(events[j].Timestamp)
	})
	var dets []detect.Detection
	for _, ev := range events {
		dets = append(dets, engine.Process(ev)...)
	}
	stats := engine.Stats
	stats.ParseErrors += len(parsed.Errors)
	return RunResult{
		Detections: dets,
		Events:     len(events),
		Errors:     parsed.Errors,
		Stats:      stats,
	}, nil
}

// Stream reads JSON lines as they arrive, applies the reorder buffer, and
// invokes emit for each detection. It returns when r reaches EOF.
func Stream(r io.Reader, format adapter.Format, engine *detect.Engine, emit func(detect.Detection) error) (RunResult, error) {
	engine.EnableWallClock()
	reorder := NewReorder(engine.Config().ReorderLateness, engine.Config().ReorderMax)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)

	var result RunResult
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		ev, err := adapter.ParseLine(append([]byte(nil), line...), format)
		if err != nil {
			result.Errors = append(result.Errors, adapter.ParseError{Line: lineNo, Reason: err.Error()})
			continue
		}
		if err := ev.Validate(); err != nil {
			result.Errors = append(result.Errors, adapter.ParseError{Line: lineNo, Reason: err.Error()})
			continue
		}
		result.Events++
		if engine.RejectFuture(ev.Timestamp) {
			continue
		}
		for _, ready := range reorder.Push(ev) {
			if err := processEmit(engine, ready, emit, &result); err != nil {
				return result, err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return result, fmt.Errorf("stream read: %w", err)
	}
	for _, ready := range reorder.Flush() {
		if err := processEmit(engine, ready, emit, &result); err != nil {
			return result, err
		}
	}
	result.Stats = engine.Stats
	result.Stats.ParseErrors += len(result.Errors)
	return result, nil
}

func processEmit(engine *detect.Engine, ev schema.Event, emit func(detect.Detection) error, result *RunResult) error {
	for _, d := range engine.Process(ev) {
		result.Detections = append(result.Detections, d)
		if emit != nil {
			if err := emit(d); err != nil {
				return err
			}
		}
	}
	return nil
}

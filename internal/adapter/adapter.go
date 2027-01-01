// Package adapter converts IdP-native JSON into the normalized schema.
package adapter

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

// Format selects a parser.
type Format string

const (
	// FormatNormalized is the detector's canonical JSONL.
	FormatNormalized Format = "normalized"
	// FormatOkta is Okta System Log-style JSONL.
	FormatOkta Format = "okta"
	// FormatEntra is Entra ID sign-in-style JSONL.
	FormatEntra Format = "entra"
)

const (
	maxLineBytes = 1 << 20 // 1 MiB per log line
	maxLines     = 1_000_000
)

// ParseError records a rejected line without aborting the feed.
type ParseError struct {
	Line   int
	Reason string
}

func (e ParseError) Error() string {
	return fmt.Sprintf("line %d: %s", e.Line, e.Reason)
}

// Result is a parsed feed. Events that fail validation are omitted and counted.
type Result struct {
	Events []schema.Event
	Errors []ParseError
}

// Parse reads JSON Lines in the given format.
func Parse(r io.Reader, format Format) (Result, error) {
	switch format {
	case FormatNormalized, FormatOkta, FormatEntra:
	default:
		return Result{}, fmt.Errorf("unknown format %q", format)
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxLineBytes)

	var out Result
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if lineNo > maxLines {
			return out, fmt.Errorf("input exceeds %d lines", maxLines)
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		ev, err := parseLine([]byte(line), format)
		if err != nil {
			out.Errors = append(out.Errors, ParseError{Line: lineNo, Reason: err.Error()})
			continue
		}
		if err := ev.Validate(); err != nil {
			out.Errors = append(out.Errors, ParseError{Line: lineNo, Reason: err.Error()})
			continue
		}
		out.Events = append(out.Events, ev)
	}
	if err := scanner.Err(); err != nil {
		return out, fmt.Errorf("read input: %w", err)
	}
	return out, nil
}

// ParseLine converts one JSON object.
func ParseLine(line []byte, format Format) (schema.Event, error) {
	return parseLine(line, format)
}

func parseLine(line []byte, format Format) (schema.Event, error) {
	if !json.Valid(line) {
		return schema.Event{}, fmt.Errorf("malformed JSON")
	}
	switch format {
	case FormatNormalized:
		return parseNormalized(line)
	case FormatOkta:
		return parseOkta(line)
	case FormatEntra:
		return parseEntra(line)
	default:
		return schema.Event{}, fmt.Errorf("unknown format %q", format)
	}
}

func parseNormalized(line []byte) (schema.Event, error) {
	var ev schema.Event
	dec := json.NewDecoder(strings.NewReader(string(line)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		return schema.Event{}, fmt.Errorf("normalized decode: %w", err)
	}
	if ev.Source == "" {
		ev.Source = schema.SourceNormalized
	}
	return ev, nil
}

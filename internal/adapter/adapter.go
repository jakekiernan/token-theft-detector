// Package adapter maps Okta System Log-style and Entra sign-in-style JSON onto schema.Event.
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

// Input formats accepted by Parse.
const (
	FormatNormalized Format = "normalized"
	FormatOkta       Format = "okta"
	FormatEntra      Format = "entra"
)

const (
	maxLineBytes = 1 << 20 // 1 MiB per log line
	maxLines     = 1_000_000
)

// ParseError is a rejected line. The feed continues.
type ParseError struct {
	Line   int
	Reason string
}

func (e ParseError) Error() string {
	return fmt.Sprintf("line %d: %s", e.Line, e.Reason)
}

// Result holds accepted events and per-line parse errors.
type Result struct {
	Events []schema.Event
	Errors []ParseError
}

// Parse reads JSONL. Bad lines are collected; the feed continues.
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

// ParseLine converts one JSON object. Callers still need to Validate.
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

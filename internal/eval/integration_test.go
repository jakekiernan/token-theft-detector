package eval_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jakekiernan/token-theft-detector/internal/adapter"
	"github.com/jakekiernan/token-theft-detector/internal/detect"
	"github.com/jakekiernan/token-theft-detector/internal/eval"
	"github.com/jakekiernan/token-theft-detector/internal/ingest"
	"github.com/jakekiernan/token-theft-detector/internal/synth"
)

func TestSyntheticEvalRecall(t *testing.T) {
	ds := synth.Generate(synth.DefaultOptions())
	dir := t.TempDir()
	if err := synth.WriteJSONL(dir, "normalized", ds); err != nil {
		t.Fatal(err)
	}
	eng := detect.NewEngine(detect.DefaultConfig())
	res, err := ingest.Batch(filepath.Join(dir, "events.jsonl"), adapter.FormatNormalized, eng)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("parse errors: %#v", res.Errors)
	}
	labels, err := eval.LoadLabels(filepath.Join(dir, "labels.json"))
	if err != nil {
		t.Fatal(err)
	}
	report := eval.Score(labels, res.Detections)
	for _, id := range []string{"TTD-001", "TTD-002", "TTD-003", "TTD-004", "TTD-005", "TTD-006"} {
		c := report.ByRule[id]
		if c.Recall < 1 {
			t.Errorf("%s recall %.3f tp=%d fn=%d fp=%d", id, c.Recall, c.TP, c.FN, c.FP)
		}
	}
	if report.Overall.Recall < 1 {
		t.Fatalf("overall recall %.3f\n%s", report.Overall.Recall, eval.FormatReport(report))
	}
	if report.Overall.FP != 0 {
		t.Fatalf("overall fp=%d\n%s", report.Overall.FP, eval.FormatReport(report))
	}
}

func TestSyntheticEvalOtherSeeds(t *testing.T) {
	for _, seed := range []uint64{7, 99} {
		opts := synth.DefaultOptions()
		opts.Seed = seed
		ds := synth.Generate(opts)
		dir := t.TempDir()
		if err := synth.WriteJSONL(dir, "normalized", ds); err != nil {
			t.Fatal(err)
		}
		eng := detect.NewEngine(detect.DefaultConfig())
		res, err := ingest.Batch(filepath.Join(dir, "events.jsonl"), adapter.FormatNormalized, eng)
		if err != nil {
			t.Fatal(err)
		}
		labels, err := eval.LoadLabels(filepath.Join(dir, "labels.json"))
		if err != nil {
			t.Fatal(err)
		}
		report := eval.Score(labels, res.Detections)
		if report.Overall.Recall < 1 || report.Overall.FP != 0 {
			t.Fatalf("seed %d\n%s", seed, eval.FormatReport(report))
		}
	}
}

func TestOktaAndEntraRoundTripEval(t *testing.T) {
	ds := synth.Generate(synth.DefaultOptions())
	for _, format := range []string{"okta", "entra"} {
		dir := t.TempDir()
		if err := synth.WriteJSONL(dir, format, ds); err != nil {
			t.Fatal(err)
		}
		eng := detect.NewEngine(detect.DefaultConfig())
		res, err := ingest.Batch(filepath.Join(dir, "events.jsonl"), adapter.Format(format), eng)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Errors) != 0 {
			t.Fatalf("%s parse errors: %#v", format, res.Errors[:min(3, len(res.Errors))])
		}
		labels, err := eval.LoadLabels(filepath.Join(dir, "labels.json"))
		if err != nil {
			t.Fatal(err)
		}
		report := eval.Score(labels, res.Detections)
		if report.Overall.Recall < 1 {
			t.Fatalf("%s recall %.3f\n%s", format, report.Overall.Recall, eval.FormatReport(report))
		}
	}
}

func TestStreamMatchesBatchOnSortedSynthetic(t *testing.T) {
	ds := synth.Generate(synth.DefaultOptions())
	dir := t.TempDir()
	if err := synth.WriteJSONL(dir, "normalized", ds); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "events.jsonl")
	batchEngine := detect.NewEngine(detect.DefaultConfig())
	batch, err := ingest.Batch(path, adapter.FormatNormalized, batchEngine)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	streamEngine := detect.NewEngine(detect.DefaultConfig())
	stream, err := ingest.Stream(f, adapter.FormatNormalized, streamEngine, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(stream.Detections) != len(batch.Detections) {
		t.Fatalf("stream detections=%d batch=%d", len(stream.Detections), len(batch.Detections))
	}
}

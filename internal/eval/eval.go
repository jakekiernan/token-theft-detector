// Package eval matches detections to generator labels and reports precision and recall.
package eval

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/detect"
	"github.com/jakekiernan/token-theft-detector/internal/synth"
)

// Slack is added on both sides of a label window when matching.
const Slack = 2 * time.Minute

// Counts is a precision/recall tally.
type Counts struct {
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
}

// Report is the full evaluation output.
type Report struct {
	Overall Counts            `json:"overall"`
	ByRule  map[string]Counts `json:"by_rule"`
}

type labelFile struct {
	Labels []synth.Label `json:"labels"`
}

// LoadLabels reads labels.json produced by the generator.
func LoadLabels(path string) ([]synth.Label, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied labels path
	if err != nil {
		return nil, err
	}
	var f labelFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	return f.Labels, nil
}

// Score matches detections to labels. Detections are collapsed by rule and
// subject so a repeated alert for the same incident is not counted twice.
func Score(labels []synth.Label, detections []detect.Detection) Report {
	collapsed := collapse(detections)
	usedDet := make([]bool, len(collapsed))
	byRule := map[string]*Counts{}
	ensure := func(id string) *Counts {
		if byRule[id] == nil {
			byRule[id] = &Counts{}
		}
		return byRule[id]
	}

	for _, lab := range labels {
		c := ensure(lab.RuleID)
		matched := false
		for i, d := range collapsed {
			if usedDet[i] {
				continue
			}
			if d.RuleID != lab.RuleID || d.SubjectID != lab.SubjectID {
				continue
			}
			if d.Timestamp.Before(lab.Start.Add(-Slack)) || d.Timestamp.After(lab.End.Add(Slack)) {
				continue
			}
			usedDet[i] = true
			matched = true
			c.TP++
			break
		}
		if !matched {
			c.FN++
		}
	}
	for i, d := range collapsed {
		if usedDet[i] {
			continue
		}
		ensure(d.RuleID).FP++
	}

	report := Report{ByRule: make(map[string]Counts, len(byRule))}
	for id, c := range byRule {
		finalize(c)
		report.ByRule[id] = *c
		report.Overall.TP += c.TP
		report.Overall.FP += c.FP
		report.Overall.FN += c.FN
	}
	finalize(&report.Overall)
	return report
}

func collapse(detections []detect.Detection) []detect.Detection {
	type key struct{ rule, subject string }
	best := map[key]detect.Detection{}
	for _, d := range detections {
		k := key{d.RuleID, d.SubjectID}
		prev, ok := best[k]
		if !ok || d.Timestamp.Before(prev.Timestamp) {
			best[k] = d
		}
	}
	out := make([]detect.Detection, 0, len(best))
	for _, d := range best {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Timestamp.Before(out[j].Timestamp)
	})
	return out
}

func finalize(c *Counts) {
	if c.TP+c.FP > 0 {
		c.Precision = float64(c.TP) / float64(c.TP+c.FP)
	}
	if c.TP+c.FN > 0 {
		c.Recall = float64(c.TP) / float64(c.TP+c.FN)
	}
}

// FormatReport renders a stable text table.
func FormatReport(r Report) string {
	ids := make([]string, 0, len(r.ByRule))
	for id := range r.ByRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := "rule     tp  fp  fn  precision  recall\n"
	for _, id := range ids {
		c := r.ByRule[id]
		out += fmt.Sprintf("%-8s %2d  %2d  %2d  %9.3f  %6.3f\n", id, c.TP, c.FP, c.FN, c.Precision, c.Recall)
	}
	c := r.Overall
	out += fmt.Sprintf("%-8s %2d  %2d  %2d  %9.3f  %6.3f\n", "overall", c.TP, c.FP, c.FN, c.Precision, c.Recall)
	return out
}

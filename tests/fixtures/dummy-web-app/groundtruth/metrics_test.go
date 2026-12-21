package groundtruth

import (
	"math"
	"path/filepath"
	"testing"
)

func TestGroundTruthManifestAndMetricsCalculator(t *testing.T) {
	m, err := LoadManifest(filepath.Join("..", "ground-truth", "elements.v1.json"))
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}

	// Verify unique IDs and presence of required categories.
	seen := make(map[string]struct{}, len(m.ExpectedElements))
	hasAmbiguous := false
	hasOOS := false
	hasCritical := false
	for _, el := range m.ExpectedElements {
		if _, dup := seen[el.ID]; dup {
			t.Fatalf("duplicate ground-truth element id %q", el.ID)
		}
		seen[el.ID] = struct{}{}
		if el.IdentityConfidence == "AMBIGUOUS" {
			hasAmbiguous = true
		}
		if el.ScopeStatus == "OUT_OF_SCOPE" {
			hasOOS = true
		}
		if el.Critical && el.ScopeStatus == "IN_SCOPE" {
			hasCritical = true
		}
	}
	if !hasAmbiguous || !hasOOS || !hasCritical || len(m.MustNotCapture) == 0 {
		t.Fatalf("manifest missing required coverage categories: ambiguous=%v oos=%v critical=%v forbidden=%d",
			hasAmbiguous, hasOOS, hasCritical, len(m.MustNotCapture))
	}

	// Verify calculator math on synthetic discovery output (1 critical FN, 1 forbidden FP, 1 dup FP).
	var sample []string
	skippedOne := false
	for _, el := range m.ExpectedElements {
		if el.ScopeStatus != "IN_SCOPE" {
			continue
		}
		if el.Critical && !skippedOne {
			skippedOne = true
			continue
		}
		sample = append(sample, el.ID)
	}
	sample = append(sample, m.MustNotCapture[0].ID, sample[0]) // forbidden + duplicate = 2 FP

	res := Evaluate(m, sample)
	if res.FalseNegatives != 1 || res.FalsePositives != 2 || res.CriticalFound != res.CriticalExpected-1 {
		t.Fatalf("unexpected metrics: %+v", res)
	}
	wantPrec := float64(res.TruePositives) / float64(res.TruePositives+2)
	wantRec := float64(res.TruePositives) / float64(res.TruePositives+1)
	if math.Abs(res.Precision-wantPrec) > 1e-9 || math.Abs(res.Recall-wantRec) > 1e-9 {
		t.Fatalf("precision/recall mismatch: got (%f, %f) want (%f, %f)", res.Precision, res.Recall, wantPrec, wantRec)
	}
}

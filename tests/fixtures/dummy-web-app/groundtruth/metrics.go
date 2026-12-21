package groundtruth

import (
	"encoding/json"
	"fmt"
	"os"
)

// ExpectedElement defines one ground-truth interactive element entry for E6-T02b evaluation.
type ExpectedElement struct {
	ID                  string `json:"id"`
	Route               string `json:"route"`
	State               string `json:"state"`
	ElementType         string `json:"element_type"`
	Anchor              string `json:"anchor"`
	AnchorSource        string `json:"anchor_source"`
	IdentityConfidence  string `json:"identity_confidence"`
	ScopeStatus         string `json:"scope_status"`
	OutOfScopeCode      string `json:"out_of_scope_reason_code,omitempty"`
	ExpectedDisposition string `json:"expected_disposition,omitempty"`
	ExpectedReasonCode  string `json:"expected_reason_code,omitempty"`
	Critical            bool   `json:"critical"`
}

// ForbiddenElement defines an element that the discovery engine must NOT capture.
type ForbiddenElement struct {
	ID     string `json:"id"`
	Route  string `json:"route"`
	Reason string `json:"reason"`
}

// Manifest represents ground-truth/elements.v1.json.
type Manifest struct {
	SchemaVersion    string             `json:"schema_version"`
	Target           string             `json:"target"`
	Description      string             `json:"description"`
	ExpectedElements []ExpectedElement  `json:"expected_elements"`
	MustNotCapture   []ForbiddenElement `json:"must_not_capture"`
}

// Metrics reports deterministic discovery evaluation metrics against a ground-truth manifest.
type Metrics struct {
	TruePositives    int
	FalsePositives   int
	FalseNegatives   int
	CriticalExpected int
	CriticalFound    int
	Precision        float64
	Recall           float64
	CriticalRecall   float64
}

// LoadManifest reads and validates a ground-truth JSON manifest file.
func LoadManifest(path string) (Manifest, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- fixture loader
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, err
	}
	if m.SchemaVersion != "ground_truth_elements.v1" || len(m.ExpectedElements) == 0 {
		return Manifest{}, fmt.Errorf("invalid ground-truth manifest %q", path)
	}
	return m, nil
}

// Evaluate computes Precision, Recall, FP, FN, and Critical Control Recall for discovered IDs.
func Evaluate(m Manifest, discoveredIDs []string) Metrics {
	expected := make(map[string]ExpectedElement, len(m.ExpectedElements))
	criticalTotal := 0
	for _, el := range m.ExpectedElements {
		if el.ScopeStatus != "IN_SCOPE" {
			continue
		}
		expected[el.ID] = el
		if el.Critical {
			criticalTotal++
		}
	}
	forbidden := make(map[string]struct{}, len(m.MustNotCapture))
	for _, fb := range m.MustNotCapture {
		forbidden[fb.ID] = struct{}{}
	}

	seen := make(map[string]struct{}, len(discoveredIDs))
	var out Metrics
	out.CriticalExpected = criticalTotal

	for _, id := range discoveredIDs {
		if _, dup := seen[id]; dup {
			out.FalsePositives++
			continue
		}
		seen[id] = struct{}{}
		if el, ok := expected[id]; ok {
			out.TruePositives++
			if el.Critical {
				out.CriticalFound++
			}
			continue
		}
		if _, bad := forbidden[id]; bad {
			out.FalsePositives++
		} else {
			out.FalsePositives++
		}
	}

	for id := range expected {
		if _, found := seen[id]; !found {
			out.FalseNegatives++
		}
	}

	if out.TruePositives+out.FalsePositives > 0 {
		out.Precision = float64(out.TruePositives) / float64(out.TruePositives+out.FalsePositives)
	}
	if out.TruePositives+out.FalseNegatives > 0 {
		out.Recall = float64(out.TruePositives) / float64(out.TruePositives+out.FalseNegatives)
	}
	if out.CriticalExpected > 0 {
		out.CriticalRecall = float64(out.CriticalFound) / float64(out.CriticalExpected)
	}
	return out
}

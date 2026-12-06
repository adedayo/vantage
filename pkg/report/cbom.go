package report

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/pqc"
)

// renderCBOM serialises observed cryptographic primitives from result into a
// CycloneDX 1.6 CBOM JSON document.
func renderCBOM(w io.Writer, result *finding.Result) error {
	target := strings.Join(result.Targets, ",")
	if target == "" {
		target = "unknown"
	}
	policy := pqc.PolicyNISTIR8547
	var primitives []observation.CryptoPrimitive
	for _, check := range result.Checks {
		if check.Observation != nil && check.Observation.Crypto != nil {
			if check.Observation.Crypto.PolicyProfile != "" {
				policy = pqc.PolicyProfile(check.Observation.Crypto.PolicyProfile)
			}
			primitives = append(primitives, check.Observation.Crypto.Primitives...)
		}
	}
	ts := result.FinishedAt
	if ts.IsZero() {
		ts = result.StartedAt
	}
	doc := pqc.BuildCBOM(target, result.Tool.Version, policy, primitives, ts)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/pqc"
)

func TestRenderCBOMProducesCycloneDX16(t *testing.T) {
	r := finding.NewResult("vantage", "v1.9.0-test")
	r.AddTarget("api.example.test:443")
	r.Checks = append(r.Checks, finding.CheckResult{
		Check:  "crypto",
		Target: "api.example.test:443",
		State:  finding.StateOK,
		Observation: &finding.Observation{
			Crypto: &observation.Crypto{
				Target:        "api.example.test:443",
				PolicyProfile: string(pqc.PolicyNISTIR8547),
				Primitives: []observation.CryptoPrimitive{
					{
						Target:         "api.example.test:443",
						Protocol:       "tls",
						Role:           "kex",
						Algorithm:      "X25519MLKEM768",
						QuantumStatus:  string(pqc.StatusPQCHybrid),
						ThreatCategory: string(pqc.ThreatPQCReady),
						PolicyProfile:  string(pqc.PolicyNISTIR8547),
					},
				},
			},
		},
	})
	var buf bytes.Buffer
	require.NoError(t, Render(&buf, r, Options{Format: FormatCBOM}))

	var doc pqc.CBOMDocument
	require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))
	assert.Equal(t, "CycloneDX", doc.BOMFormat)
	assert.Equal(t, "1.6", doc.SpecVersion)
	require.Len(t, doc.Components, 1)
	assert.Equal(t, "X25519MLKEM768", doc.Components[0].Name)
}

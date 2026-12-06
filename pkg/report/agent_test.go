package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/finding"
)

func TestRenderAgentIncludesCoverageAndNextSteps(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, Render(&buf, sample(), Options{Format: FormatAgent}))

	var env AgentEnvelope
	require.NoError(t, json.Unmarshal(buf.Bytes(), &env))
	assert.Equal(t, "partial_failure", env.Status)
	assert.Equal(t, 2, env.Coverage[string(finding.StateOK)])
	assert.Equal(t, 1, env.Coverage[string(finding.StateNotChecked)])
	assert.NotEmpty(t, env.NextSteps)
}

package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCapabilityManifestIncludesAgenticSurfaces(t *testing.T) {
	m := buildCapabilityManifest()
	assert.Equal(t, "vantage", m.Tool.Name)
	assert.True(t, m.Safety.ReadOnly)
	assert.False(t, m.Safety.MutatesTarget)
	assert.Contains(t, m.Formats, "agent")
	assert.Contains(t, m.Formats, "cbom")
	assert.Equal(t, "vantage mcp serve", m.Integrations.MCPStdio)

	cmdNames := map[string]bool{}
	for _, c := range m.Commands {
		cmdNames[c.Name] = true
	}
	assert.True(t, cmdNames["audit"])
	assert.True(t, cmdNames["crypto"])
	assert.True(t, cmdNames["mcp"])
	assert.True(t, cmdNames["schema"])
	assert.True(t, cmdNames["capabilities"])

	md := renderCapabilitiesMarkdown(m)
	assert.Contains(t, md, "vantage mcp serve")
	assert.Contains(t, md, "CycloneDX")
}

func TestValidateLoopbackAddr(t *testing.T) {
	require.NoError(t, validateLoopbackAddr("127.0.0.1:8787"))
	require.NoError(t, validateLoopbackAddr("localhost:8787"))
	require.NoError(t, validateLoopbackAddr("[::1]:8787"))
	assert.Error(t, validateLoopbackAddr("0.0.0.0:8787"))
	assert.Error(t, validateLoopbackAddr("192.168.1.5:8787"))
	assert.Error(t, validateLoopbackAddr("not-an-addr"))
}

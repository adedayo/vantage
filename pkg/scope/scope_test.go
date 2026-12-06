package scope_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/scope"
)

func TestPolicyAllowDenyAndBoundaryMatching(t *testing.T) {
	p := scope.Policy{
		Allow: []string{"example.com"},
		Deny:  []string{"restricted.example.com"},
	}

	assert.NoError(t, p.Check("example.com"))
	assert.NoError(t, p.Check("api.example.com"))
	assert.NoError(t, p.Check("api.example.com:443"))
	assert.Error(t, p.Check("notexample.com"), "suffix lookalike must be refused")
	assert.Error(t, p.Check("restricted.example.com"), "deny rule must take precedence")
	assert.Error(t, p.Check("sub.restricted.example.com"), "descendant of deny rule must be refused")
}

func TestLoadScopeFileAndEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scope.txt")
	content := "# Authorised domains\nexample.org\n!admin.example.org\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	p, err := scope.Load(nil, nil, path)
	require.NoError(t, err)
	assert.True(t, p.Active())
	assert.NoError(t, p.Check("www.example.org"))
	assert.Error(t, p.Check("admin.example.org"))
	assert.Error(t, p.Check("other.net"))

	t.Setenv("VANTAGE_SCOPE_FILE", path)
	pEnv, err := scope.Load(nil, nil, "")
	require.NoError(t, err)
	assert.NoError(t, pEnv.Check("example.org"))
	assert.Error(t, pEnv.Check("other.net"))
}

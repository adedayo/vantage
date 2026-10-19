package audit_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/audit"
)

func selectedCheckNames(checks []audit.Check) []string {
	names := make([]string, 0, len(checks))
	for _, check := range checks {
		names = append(names, check.Describe().Name)
	}
	return names
}

func TestDanglingAddressCheckIsExplicitOptIn(t *testing.T) {
	deep, err := (audit.Selection{Profile: audit.ProfileDeep}).Resolve()
	require.NoError(t, err)
	assert.NotContains(t, selectedCheckNames(deep), "dangle")

	only, err := (audit.Selection{Only: []string{"dangle"}}).Resolve()
	require.NoError(t, err)
	assert.Equal(t, []string{"dangle"}, selectedCheckNames(only))

	enabled, err := (audit.Selection{
		Profile: audit.ProfileSurface, ProbeAddresses: true,
	}).Resolve()
	require.NoError(t, err)
	assert.Contains(t, selectedCheckNames(enabled), "dangle")

	skipped, err := (audit.Selection{
		Profile: audit.ProfileSurface, ProbeAddresses: true,
		Skip: []string{"dangle"},
	}).Resolve()
	require.NoError(t, err)
	assert.NotContains(t, selectedCheckNames(skipped), "dangle")
}

func TestDanglingAddressCheckRejectsNoNetworkSelection(t *testing.T) {
	for _, selection := range []audit.Selection{
		{Only: []string{"dangle"}, NoNetwork: true},
		{ProbeAddresses: true, NoNetwork: true},
		{Profile: audit.ProfileSurface, ProbeAddresses: true, Skip: []string{"dangle"}, NoNetwork: true},
	} {
		_, err := selection.Resolve()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "dangle")
		assert.Contains(t, err.Error(), "--no-network")
	}
}

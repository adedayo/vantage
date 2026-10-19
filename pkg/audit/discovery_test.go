package audit

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/discovery"
	"github.com/adedayo/vantage/pkg/finding"
)

type discoveredTestSource struct {
	names []string
	err   error
}

func (discoveredTestSource) Name() string { return "passive-test" }
func (s discoveredTestSource) Search(context.Context, string) ([]string, []string, error) {
	return s.names, nil, s.err
}

func TestDiscoveryFeedsDownstreamChecksWithoutExplicitHosts(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(map[bool]string{false: "passive", true: "active"}[active], func(t *testing.T) {
			resolver := dangleZone(t)
			var got Target
			check := CheckFunc{Description: Description{Name: "capture", Summary: "capture", Egress: EgressProfile{Resolver: true}},
				Fn: func(_ context.Context, target Target) (Outcome, error) {
					got = target
					return Outcome{State: finding.StateOK}, nil
				}}
			sources := []discovery.Source{}
			if !active {
				sources = append(sources, discoveredTestSource{names: []string{"www.example.test", "out-of-scope.test"}, err: errors.New("partial source")})
			}
			r := Runner{Resolver: resolver, Checks: []Check{check}, Discover: true,
				Discovery: discovery.Options{Active: active, Budget: 1}, DiscoverySources: sources}
			// Passive mode has no active candidate budget.
			if !active {
				r.Discovery.Budget = 0
			}
			result := finding.NewResult("vantage", "test")
			require.NoError(t, r.Run(context.Background(), result, "example.test"))
			assert.Equal(t, []string{"www.example.test"}, got.Hosts)
			wantSource := "passive-test"
			if active {
				wantSource = "generated"
			}
			assert.Equal(t, wantSource, got.HostSources["www.example.test"])
			require.Len(t, result.Checks, 2)
			found := false
			for _, resultCheck := range result.Checks {
				if resultCheck.Check == "discovery" {
					found = true
					assert.Equal(t, finding.StateCheckFailed, resultCheck.State)
					require.NotNil(t, resultCheck.Observation)
					require.NotNil(t, resultCheck.Observation.Discovery)
				}
			}
			assert.True(t, found)
			assert.Contains(t, result.Summary.GradeScope, "best effort")
			assert.True(t, result.HasFailures(), "partial discovery must produce the CLI's partial-result exit status")
			require.Len(t, result.Errors, 1)
			assert.Equal(t, finding.ErrCodeDiscoveryIncomplete, result.Errors[0].Code)
		})
	}
}

func TestDiscoveryRejectsIncompatibleOptionsBeforeEgress(t *testing.T) {
	assessor, err := NewAssessor(testClient)
	require.NoError(t, err)
	for _, req := range []Request{
		{Discover: true, Selection: Selection{NoNetwork: true}},
		{Discovery: discovery.Options{Active: true}},
		{Discover: true, Discovery: discovery.Options{Budget: -1}},
		{Discover: true, Discovery: discovery.Options{Budget: 1}},
	} {
		_, err := assessor.Assess(context.Background(), req)
		require.Error(t, err)
	}
	caps, err := assessor.Catalogue(context.Background())
	require.NoError(t, err)
	assert.True(t, caps.DiscoveryEgress.Resolver)
	assert.Contains(t, caps.DiscoveryEgress.ThirdParty, ServiceHackerTarget)
	assert.Contains(t, caps.ThirdPartyEndpoints, "api.hackertarget.com")
}

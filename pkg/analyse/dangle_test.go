package analyse

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/observation"
)

func dangleIdentity(chainValid bool, names ...string) observation.AddressProbe {
	covers := false
	return observation.AddressProbe{
		Host: "www.example.com", Address: netip.MustParseAddr("192.0.2.10"),
		Provider: "Amazon Web Services", Class: "dedicated",
		Prefix: netip.MustParsePrefix("192.0.2.0/24"), Probed: true,
		TLS: &observation.ServiceObservation{
			State: observation.ServiceResponding,
			Evidence: observation.ServiceEvidence{
				CertificateNames: names, CertificateNameCount: len(names),
				CertificateChainValid: &chainValid, CertificateCoversSNI: &covers,
			},
		},
		HTTP: &observation.ServiceObservation{State: observation.ServiceResponding},
	}
}

func dangleFinding(t *testing.T, findings []finding.Finding, id string) finding.Finding {
	t.Helper()
	for _, result := range findings {
		if result.ID == id {
			return result
		}
	}
	t.Fatalf("finding %s not found in %#v", id, findings)
	return finding.Finding{}
}

func TestDanglingAddressesFindsTrustedUnrelatedIdentity(t *testing.T) {
	pair := dangleIdentity(true, "other.example.net")
	findings := DanglingAddresses(Origin{Target: "example.com"},
		observation.Addresses{Related: []string{"example.com"}, Probes: []observation.AddressProbe{pair}})

	require.Len(t, findings, 1)
	assert.Equal(t, "SURF-DANGLE-001", findings[0].ID)
	assert.Equal(t, finding.SeverityHigh, findings[0].Severity)
	assert.Equal(t, finding.ConfidenceHigh, findings[0].Confidence)
	var hasHost, hasAddress bool
	for _, evidence := range findings[0].Evidence {
		hasHost = hasHost || evidence.Name == "dangle.host" && evidence.Value == pair.Host
		hasAddress = hasAddress || evidence.Name == "dangle.address" && evidence.Value == pair.Address.String()
	}
	assert.True(t, hasHost)
	assert.True(t, hasAddress)
}

func TestDanglingAddressesRequiresCompleteUnrelatedCertificateNames(t *testing.T) {
	t.Run("untrusted identity", func(t *testing.T) {
		pair := dangleIdentity(false, "other.example.net")
		findings := DanglingAddresses(Origin{Target: "example.com"},
			observation.Addresses{Related: []string{"example.com"}, Probes: []observation.AddressProbe{pair}})
		require.Len(t, findings, 1)
		assert.Equal(t, "SURF-DANGLE-002", findings[0].ID)
		assert.Equal(t, finding.ConfidenceMedium, findings[0].Confidence)
	})

	for _, tc := range []struct {
		name string
		edit func(*observation.AddressProbe)
	}{
		{
			name: "related certificate name",
			edit: func(pair *observation.AddressProbe) {
				pair.TLS.Evidence.CertificateNames = []string{"api.example.com"}
				pair.TLS.Evidence.CertificateNameCount = 1
			},
		},
		{
			name: "truncated name set",
			edit: func(pair *observation.AddressProbe) {
				pair.TLS.Evidence.CertificateNameCount = 101
			},
		},
		{
			name: "unknown coverage",
			edit: func(pair *observation.AddressProbe) {
				pair.TLS.Evidence.CertificateCoversSNI = nil
			},
		},
		{
			name: "shared edge",
			edit: func(pair *observation.AddressProbe) {
				pair.Class = "shared-edge"
			},
		},
		{
			name: "unknown handshake",
			edit: func(pair *observation.AddressProbe) {
				pair.TLS.State = observation.ServiceUnknown
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := dangleIdentity(true, "other.example.net")
			tc.edit(&pair)
			findings := DanglingAddresses(Origin{Target: "example.com"},
				observation.Addresses{Related: []string{"example.com"}, Probes: []observation.AddressProbe{pair}})
			assert.Empty(t, findings)
		})
	}
}

func TestDanglingAddressesRedirectAndRefusalRules(t *testing.T) {
	t.Run("unrelated absolute redirect after TLS refusal", func(t *testing.T) {
		pair := dangleIdentity(false, "other.example.net")
		pair.TLS = &observation.ServiceObservation{State: observation.ServiceNotResponding}
		pair.HTTP = &observation.ServiceObservation{
			State:    observation.ServiceResponding,
			Evidence: observation.ServiceEvidence{Location: "https://other.example.net/path"},
		}
		findings := DanglingAddresses(Origin{Target: "example.com"},
			observation.Addresses{Related: []string{"example.com"}, Probes: []observation.AddressProbe{pair}})
		require.Len(t, findings, 1)
		assert.Equal(t, "SURF-DANGLE-002", findings[0].ID)
		assert.Equal(t, finding.ConfidenceLow, findings[0].Confidence)
	})

	t.Run("relative redirect is not a finding", func(t *testing.T) {
		pair := dangleIdentity(false, "other.example.net")
		pair.TLS = &observation.ServiceObservation{State: observation.ServiceNotResponding}
		pair.HTTP.Evidence.Location = "/elsewhere"
		findings := DanglingAddresses(Origin{Target: "example.com"},
			observation.Addresses{Related: []string{"example.com"}, Probes: []observation.AddressProbe{pair}})
		assert.Empty(t, findings)
	})

	t.Run("both ports definitively refuse", func(t *testing.T) {
		pair := dangleIdentity(false, "other.example.net")
		pair.TLS = &observation.ServiceObservation{State: observation.ServiceNotResponding}
		pair.HTTP = &observation.ServiceObservation{State: observation.ServiceNotResponding}
		findings := DanglingAddresses(Origin{Target: "example.com"},
			observation.Addresses{Related: []string{"example.com"}, Probes: []observation.AddressProbe{pair}})
		require.Len(t, findings, 1)
		assert.Equal(t, "SURF-DANGLE-005", findings[0].ID)
	})
}

func TestDanglingAddressesLoadBalancerBannerIsExactAndIndependent(t *testing.T) {
	for _, tc := range []struct {
		name     string
		provider string
		server   string
		want     bool
	}{
		{name: "recognized AWS banner", provider: "Amazon Web Services", server: "awselb/2.0", want: true},
		{name: "other provider", provider: "Google Cloud", server: "awselb/2.0"},
		{name: "unrecognized banner", provider: "Amazon Web Services", server: "elb/2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := dangleIdentity(true, "www.example.com")
			pair.Provider = tc.provider
			pair.HTTP.Evidence.Server = tc.server
			findings := DanglingAddresses(Origin{Target: "example.com"},
				observation.Addresses{Related: []string{"example.com"}, Probes: []observation.AddressProbe{pair}})
			if tc.want {
				require.Len(t, findings, 1)
				assert.Equal(t, "SURF-DANGLE-004", findings[0].ID)
			} else {
				assert.Empty(t, findings)
			}
		})
	}
}

func TestDanglingAddressesWildcardDemotesConfidence(t *testing.T) {
	pair := dangleIdentity(true, "other.example.net")
	pair.Wildcard = true
	findings := DanglingAddresses(Origin{Target: "example.com"},
		observation.Addresses{Related: []string{"example.com"}, Probes: []observation.AddressProbe{pair}})

	require.Len(t, findings, 1)
	assert.Equal(t, finding.ConfidenceLow, findings[0].Confidence)
	assert.Contains(t, findings[0].Evidence, finding.ComputedEvidence("dangle.wildcard_zone", "true"))
}

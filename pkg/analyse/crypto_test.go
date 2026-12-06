package analyse

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/pqc"
)

func TestServiceCryptoFlagsClassicalTLSAndSSH(t *testing.T) {
	pqcFalse := false
	observations := []observation.ServiceObservation{
		{
			Host: "legacy.example.test", Port: 443, Protocol: "https", Layer: observation.ServiceLayerTLS,
			State: observation.ServiceResponding,
			Evidence: observation.ServiceEvidence{
				TLSVersion:             "TLS 1.2",
				TLSSupportedVersions:   []string{"TLS 1.2"},
				CipherSuite:            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				TLSNegotiatedGroup:     "X25519",
				TLSPQCSupported:        &pqcFalse,
				LeafPublicKeyAlgorithm: "RSA",
				LeafPublicKeyBits:      2048,
				LeafSignatureAlgorithm: "SHA256-RSA",
				CertLifetimeDays:       395,
			},
		},
		{
			Host: "legacy.example.test", Port: 22, Protocol: "ssh", Layer: observation.ServiceLayerSSH,
			State: observation.ServiceResponding,
			Evidence: observation.ServiceEvidence{
				SSHKexAlgorithms:     []string{"curve25519-sha256", "diffie-hellman-group14-sha1"},
				SSHHostKeyAlgorithms: []string{"ssh-rsa"},
				SSHPQCSupported:      &pqcFalse,
			},
		},
	}

	findings, cryptoObs := ServiceCrypto(Origin{Target: "legacy.example.test"}, observations, pqc.PolicyCNSA20)
	require.NotNil(t, cryptoObs)
	assert.NotEmpty(t, cryptoObs.Primitives)

	ids := map[string]bool{}
	for _, f := range findings {
		ids[f.ID] = true
	}
	assert.True(t, ids["SURF-CRYPTO-001"], "expected HNDL TLS finding")
	assert.True(t, ids["SURF-CRYPTO-002"], "expected TLS 1.2-only finding")
	assert.True(t, ids["SURF-CRYPTO-004"], "expected CNSA 2.0 AES-128 finding")
	assert.True(t, ids["SURF-CRYPTO-005"], "expected classical cert inventory finding")
	assert.True(t, ids["SURF-CRYPTO-007"], "expected long cert lifetime agility finding")
	assert.True(t, ids["SURF-CRYPTO-008"], "expected SSH classical KEX finding")
	assert.True(t, ids["SURF-CRYPTO-009"], "expected weak SSH algorithm finding")
}

func TestDNSAndDKIMCryptoExtractsPrimitives(t *testing.T) {
	zone := &DNSSECZone{
		Keys: []DNSKEY{{KeyTag: 12345, Flags: 257, Algorithm: 13}},
	}
	dkim := []DKIMKey{{Selector: "s1", KeyType: "rsa", Bits: 2048, Valid: true}}

	findings, prims := DNSAndDKIMCrypto(Origin{Target: "example.test"}, zone, dkim, pqc.PolicyNISTIR8547)
	require.Len(t, prims, 2)
	require.Len(t, findings, 1)
	assert.Equal(t, "SURF-CRYPTO-010", findings[0].ID)
}

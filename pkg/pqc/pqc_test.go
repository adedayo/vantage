package pqc_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/pqc"
)

func TestClassifyTLSGroupAcrossPolicies(t *testing.T) {
	nist := pqc.ClassifyTLSGroup("X25519MLKEM768", pqc.PolicyNISTIR8547)
	assert.Equal(t, pqc.StatusPQCHybrid, nist.QuantumStatus)
	assert.Equal(t, pqc.ThreatPQCReady, nist.ThreatCategory)

	cnsa768 := pqc.ClassifyTLSGroup("X25519MLKEM768", pqc.PolicyCNSA20)
	assert.Equal(t, pqc.StatusPQCHybrid, cnsa768.QuantumStatus)
	assert.Equal(t, pqc.ThreatHNDLKEX, cnsa768.ThreatCategory)

	cnsa1024 := pqc.ClassifyTLSGroup("SecP384r1MLKEM1024", pqc.PolicyCNSA20)
	assert.Equal(t, pqc.StatusPQCHybrid, cnsa1024.QuantumStatus)
	assert.Equal(t, pqc.ThreatPQCReady, cnsa1024.ThreatCategory)

	classical := pqc.ClassifyTLSGroup("X25519", pqc.PolicyNISTIR8547)
	assert.Equal(t, pqc.StatusQuantumVulnerableKEX, classical.QuantumStatus)
	assert.Equal(t, pqc.ThreatHNDLKEX, classical.ThreatCategory)
}

func TestClassifyTLSCipherPolicyDifferences(t *testing.T) {
	aes128NIST := pqc.ClassifyTLSCipher("TLS_AES_128_GCM_SHA256", pqc.PolicyNISTIR8547)
	assert.Equal(t, pqc.StatusSymmetricQuantumSafe, aes128NIST.QuantumStatus)

	aes128CNSA := pqc.ClassifyTLSCipher("TLS_AES_128_GCM_SHA256", pqc.PolicyCNSA20)
	assert.Equal(t, pqc.StatusSymmetricQuantumWeak, aes128CNSA.QuantumStatus)

	broken := pqc.ClassifyTLSCipher("TLS_RSA_WITH_RC4_128_SHA", pqc.PolicyNISTIR8547)
	assert.Equal(t, pqc.StatusClassicallyBroken, broken.QuantumStatus)
}

func TestBuildCBOMDeterminism(t *testing.T) {
	pqcFalse := false
	obs := observation.ServiceObservation{
		Host: "api.example.test", Port: 443, Protocol: "https", Layer: observation.ServiceLayerTLS,
		State: observation.ServiceResponding,
		Evidence: observation.ServiceEvidence{
			TLSVersion:             "TLS 1.3",
			CipherSuite:            "TLS_AES_256_GCM_SHA384",
			TLSNegotiatedGroup:     "X25519",
			TLSPQCSupported:        &pqcFalse,
			LeafPublicKeyAlgorithm: "RSA",
			LeafPublicKeyBits:      2048,
			LeafSignatureAlgorithm: "SHA256-RSA",
			CertLifetimeDays:       365,
		},
	}
	prims := pqc.ExtractServicePrimitives(obs, pqc.PolicyNISTIR8547)
	require.GreaterOrEqual(t, len(prims), 3)

	cbom := pqc.BuildCBOM("api.example.test", "1.9.0", pqc.PolicyNISTIR8547, prims, time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC))
	assert.Equal(t, "CycloneDX", cbom.BOMFormat)
	assert.Equal(t, "1.6", cbom.SpecVersion)
	assert.Len(t, cbom.Components, len(prims))
	assert.Equal(t, "cryptographic-asset", cbom.Components[0].Type)
}

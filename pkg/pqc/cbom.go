package pqc

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"time"

	"github.com/adedayo/vantage/pkg/observation"
)

// CBOMDocument models a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)
// JSON interchange document shared across Vantage, CheckMate, and Trawl.
type CBOMDocument struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber,omitempty"`
	Version      int             `json:"version"`
	Metadata     CBOMMetadata    `json:"metadata"`
	Components   []CBOMComponent `json:"components"`
}

// CBOMMetadata describes the producing tool and target scope.
type CBOMMetadata struct {
	Timestamp string         `json:"timestamp"`
	Tools     []CBOMTool     `json:"tools,omitempty"`
	Component *CBOMComponent `json:"component,omitempty"`
}

// CBOMTool identifies the scanner that produced the CBOM.
type CBOMTool struct {
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// CBOMComponent represents a single CycloneDX cryptographic-asset component.
type CBOMComponent struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref,omitempty"`
	Name             string            `json:"name"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *CBOMEvidence     `json:"evidence,omitempty"`
	Properties       []CBOMProperty    `json:"properties,omitempty"`
}

// CryptoProperties mirrors CycloneDX 1.6 cryptographic-asset metadata.
type CryptoProperties struct {
	AssetType           string               `json:"assetType"` // algorithm, certificate, protocol, related-crypto-material
	AlgorithmProperties *AlgorithmProperties `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *ProtocolProperties  `json:"protocolProperties,omitempty"`
	OID                 string               `json:"oid,omitempty"`
}

// AlgorithmProperties carries CycloneDX 1.6 algorithm metadata.
type AlgorithmProperties struct {
	Primitive       string `json:"primitive,omitempty"` // key-agree, kem, ae, signature, hash, pke
	ParameterSetID  string `json:"parameterSetIdentifier,omitempty"`
	Curve           string `json:"curve,omitempty"`
	NISTQuantumLvl  int    `json:"nistQuantumSecurityLevel"`
	ClassicalSecBit int    `json:"classicalSecurityLevel,omitempty"`
}

// ProtocolProperties carries CycloneDX 1.6 protocol metadata.
type ProtocolProperties struct {
	Type    string `json:"type,omitempty"` // tls, ssh, dnssec, dkim
	Version string `json:"version,omitempty"`
}

// CBOMEvidence records where the cryptographic asset was observed.
type CBOMEvidence struct {
	Occurrences []CBOMOccurrence `json:"occurrences,omitempty"`
}

// CBOMOccurrence pinpoints a host:port or file:line occurrence.
type CBOMOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

// CBOMProperty stores namespaced PQC classification metadata.
type CBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BuildCBOM creates a deterministic CycloneDX 1.6 CBOM document from observed
// cryptographic primitives.
func BuildCBOM(target, toolVersion string, policy PolicyProfile, primitives []observation.CryptoPrimitive, now time.Time) CBOMDocument {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	policy = normalizePolicy(policy)
	if toolVersion == "" {
		toolVersion = "dev"
	}

	sorted := append([]observation.CryptoPrimitive(nil), primitives...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Target != sorted[j].Target {
			return sorted[i].Target < sorted[j].Target
		}
		if sorted[i].Protocol != sorted[j].Protocol {
			return sorted[i].Protocol < sorted[j].Protocol
		}
		if sorted[i].Role != sorted[j].Role {
			return sorted[i].Role < sorted[j].Role
		}
		return sorted[i].Algorithm < sorted[j].Algorithm
	})

	components := make([]CBOMComponent, 0, len(sorted))
	for _, p := range sorted {
		refSum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", p.Target, p.Protocol, p.Role, p.Algorithm)))
		bomRef := fmt.Sprintf("crypto:%x", refSum[:8])

		assetType := "algorithm"
		if p.Role == "protocol" {
			assetType = "protocol"
		}
		props := []CBOMProperty{
			{Name: "pqc:quantum_status", Value: p.QuantumStatus},
			{Name: "pqc:threat_category", Value: p.ThreatCategory},
			{Name: "pqc:policy_profile", Value: string(policy)},
			{Name: "pqc:source_layer", Value: "transport"},
			{Name: "pqc:protocol", Value: p.Protocol},
			{Name: "pqc:role", Value: p.Role},
		}
		if p.AgilitySignal != "" {
			props = append(props, CBOMProperty{Name: "pqc:agility_signal", Value: p.AgilitySignal})
		}
		if p.Detail != "" {
			props = append(props, CBOMProperty{Name: "pqc:detail", Value: p.Detail})
		}

		comp := CBOMComponent{
			Type:   "cryptographic-asset",
			BOMRef: bomRef,
			Name:   p.Algorithm,
			CryptoProperties: &CryptoProperties{
				AssetType: assetType,
				AlgorithmProperties: &AlgorithmProperties{
					Primitive:       cyclonedxPrimitive(p.Role),
					ParameterSetID:  parameterSetString(p.KeyBits),
					Curve:           p.Curve,
					NISTQuantumLvl:  nistQuantumLevel(p.QuantumStatus, p.Algorithm),
					ClassicalSecBit: p.KeyBits,
				},
			},
			Evidence: &CBOMEvidence{
				Occurrences: []CBOMOccurrence{{Location: p.Target}},
			},
			Properties: props,
		}
		components = append(components, comp)
	}

	return CBOMDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: CBOMMetadata{
			Timestamp: now.UTC().Format(time.RFC3339),
			Tools: []CBOMTool{
				{Vendor: "adedayo", Name: "vantage", Version: toolVersion},
			},
			Component: &CBOMComponent{
				Type: "application",
				Name: target,
			},
		},
		Components: components,
	}
}

func cyclonedxPrimitive(role string) string {
	switch role {
	case "kex":
		return "key-agree"
	case "cipher":
		return "ae"
	case "signature", "host_key", "dnssec", "dkim":
		return "signature"
	case "public_key":
		return "pke"
	case "mac":
		return "mac"
	default:
		return "other"
	}
}

func parameterSetString(bits int) string {
	if bits <= 0 {
		return ""
	}
	return fmt.Sprintf("%d", bits)
}

func nistQuantumLevel(status, alg string) int {
	switch QuantumStatus(status) {
	case StatusPQCPure, StatusPQCHybrid:
		if len(alg) > 0 && (containsAny(alg, "1024", "87", "384")) {
			return 5
		}
		return 3
	case StatusSymmetricQuantumSafe:
		return 1
	default:
		return 0
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
	}
	return false
}

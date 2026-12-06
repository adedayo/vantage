// Package pqc implements the shared deterministic Post-Quantum Cryptography
// (PQC) classification taxonomy and CycloneDX 1.6 CBOM builder for transport,
// protocol, certificate, and DNS cryptographic observations.
package pqc

import (
	"fmt"
	"sort"
	"strings"

	"github.com/adedayo/vantage/pkg/observation"
)

// QuantumStatus classifies a cryptographic primitive's readiness against both
// classical and cryptographically relevant quantum computers (CRQCs).
type QuantumStatus string

const (
	StatusPQCPure              QuantumStatus = "pqc_pure"
	StatusPQCHybrid            QuantumStatus = "pqc_hybrid"
	StatusQuantumVulnerableKEX QuantumStatus = "quantum_vulnerable_kex"
	StatusQuantumVulnerableSig QuantumStatus = "quantum_vulnerable_sig"
	StatusSymmetricQuantumWeak QuantumStatus = "symmetric_quantum_weak"
	StatusSymmetricQuantumSafe QuantumStatus = "symmetric_quantum_safe"
	StatusClassicallyBroken    QuantumStatus = "classically_broken"
	StatusUnknown              QuantumStatus = "unknown"
)

// ThreatCategory separates Harvest Now, Decrypt Later (HNDL) urgency from
// medium-term signature migration, Grover symmetric strength, classical
// hygiene, and crypto-agility readiness.
type ThreatCategory string

const (
	ThreatHNDLKEX            ThreatCategory = "hndl_kex"
	ThreatSignatureMigration ThreatCategory = "signature_migration"
	ThreatSymmetricGrover    ThreatCategory = "symmetric_grover"
	ThreatClassicalBroken    ThreatCategory = "classical_broken"
	ThreatCryptoAgility      ThreatCategory = "crypto_agility"
	ThreatPQCReady           ThreatCategory = "pqc_ready"
)

// PolicyProfile selects the governing PQC compliance baseline.
type PolicyProfile string

const (
	PolicyNISTIR8547 PolicyProfile = "nist-ir-8547"
	PolicyCNSA20     PolicyProfile = "cnsa-2.0"
	PolicyNCSCUK     PolicyProfile = "ncsc-uk"
)

// ParsePolicyProfile validates a policy profile name, defaulting empty to
// nist-ir-8547.
func ParsePolicyProfile(s string) (PolicyProfile, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", string(PolicyNISTIR8547), "nist":
		return PolicyNISTIR8547, nil
	case string(PolicyCNSA20), "cnsa2", "cnsa":
		return PolicyCNSA20, nil
	case string(PolicyNCSCUK), "ncsc":
		return PolicyNCSCUK, nil
	default:
		return "", fmt.Errorf("unknown PQC policy profile %q (want one of: %s, %s, %s)",
			s, PolicyNISTIR8547, PolicyCNSA20, PolicyNCSCUK)
	}
}

// Classification is the deterministic judgement of one cryptographic primitive.
type Classification struct {
	Algorithm      string         `json:"algorithm"`
	Role           string         `json:"role"`
	QuantumStatus  QuantumStatus  `json:"quantum_status"`
	ThreatCategory ThreatCategory `json:"threat_category"`
	PolicyProfile  PolicyProfile  `json:"policy_profile"`
	AgilitySignal  string         `json:"agility_signal,omitempty"`
	Detail         string         `json:"detail,omitempty"`
}

// ClassifyTLSGroup classifies a TLS key-exchange named group (such as
// X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, CurveP256).
func ClassifyTLSGroup(group string, policy PolicyProfile) Classification {
	policy = normalizePolicy(policy)
	g := strings.TrimSpace(group)
	lower := strings.ToLower(g)
	c := Classification{Algorithm: g, Role: "kex", PolicyProfile: policy}

	switch {
	case lower == "":
		c.QuantumStatus = StatusUnknown
		c.ThreatCategory = ThreatHNDLKEX
		c.Detail = "negotiated key-exchange group not observed"
	case strings.Contains(lower, "mlkem1024"):
		c.QuantumStatus = StatusPQCHybrid
		c.ThreatCategory = ThreatPQCReady
		c.Detail = "hybrid ML-KEM-1024 key exchange meets both NIST IR 8547 and CNSA 2.0"
	case strings.Contains(lower, "mlkem768") || strings.Contains(lower, "mlkem512") || strings.Contains(lower, "kyber"):
		c.QuantumStatus = StatusPQCHybrid
		if policy == PolicyCNSA20 {
			c.ThreatCategory = ThreatHNDLKEX
			c.Detail = "hybrid ML-KEM-768 mitigates HNDL; CNSA 2.0 prefers ML-KEM-1024"
		} else {
			c.ThreatCategory = ThreatPQCReady
			c.Detail = "hybrid post-quantum key exchange mitigates HNDL"
		}
	case strings.HasPrefix(lower, "ml-kem") || strings.HasPrefix(lower, "mlkem"):
		c.QuantumStatus = StatusPQCPure
		c.ThreatCategory = ThreatPQCReady
		c.Detail = "pure post-quantum ML-KEM key encapsulation"
	case strings.Contains(lower, "x25519") || strings.Contains(lower, "p256") || strings.Contains(lower, "p384") ||
		strings.Contains(lower, "p521") || strings.Contains(lower, "secp") || strings.Contains(lower, "ffdhe"):
		c.QuantumStatus = StatusQuantumVulnerableKEX
		c.ThreatCategory = ThreatHNDLKEX
		c.Detail = "classical elliptic-curve or finite-field key exchange is vulnerable to Harvest Now, Decrypt Later"
	default:
		c.QuantumStatus = StatusUnknown
		c.ThreatCategory = ThreatHNDLKEX
		c.Detail = "unrecognised key-exchange group"
	}
	return c
}

// ClassifyTLSCipher classifies a TLS cipher suite under the given policy.
func ClassifyTLSCipher(suite string, policy PolicyProfile) Classification {
	policy = normalizePolicy(policy)
	s := strings.TrimSpace(suite)
	upper := strings.ToUpper(s)
	c := Classification{Algorithm: s, Role: "cipher", PolicyProfile: policy}

	switch {
	case upper == "":
		c.QuantumStatus = StatusUnknown
		c.ThreatCategory = ThreatSymmetricGrover
	case strings.Contains(upper, "RC4") || strings.Contains(upper, "3DES") ||
		strings.Contains(upper, "DES_") || strings.Contains(upper, "EXPORT") ||
		strings.Contains(upper, "NULL") || strings.Contains(upper, "_MD5") ||
		strings.HasSuffix(upper, "_SHA"):
		c.QuantumStatus = StatusClassicallyBroken
		c.ThreatCategory = ThreatClassicalBroken
		c.Detail = "cipher suite uses classically broken encryption or MAC primitives"
	case strings.Contains(upper, "TLS_RSA_WITH_"):
		c.QuantumStatus = StatusQuantumVulnerableKEX
		c.ThreatCategory = ThreatHNDLKEX
		c.Detail = "static RSA key transport lacks forward secrecy and is vulnerable to HNDL"
	case strings.Contains(upper, "AES_256"):
		c.QuantumStatus = StatusSymmetricQuantumSafe
		c.ThreatCategory = ThreatPQCReady
		c.Detail = "256-bit symmetric cipher provides 128-bit post-quantum Grover security"
	case strings.Contains(upper, "CHACHA20_POLY1305"):
		if policy == PolicyCNSA20 {
			c.QuantumStatus = StatusSymmetricQuantumWeak
			c.ThreatCategory = ThreatSymmetricGrover
			c.Detail = "ChaCha20-Poly1305 is 256-bit but outside the CNSA 2.0 AES-256 algorithm set"
		} else {
			c.QuantumStatus = StatusSymmetricQuantumSafe
			c.ThreatCategory = ThreatPQCReady
			c.Detail = "256-bit ChaCha20-Poly1305 provides strong post-quantum symmetric security"
		}
	case strings.Contains(upper, "AES_128"):
		if policy == PolicyCNSA20 {
			c.QuantumStatus = StatusSymmetricQuantumWeak
			c.ThreatCategory = ThreatSymmetricGrover
			c.Detail = "AES-128 does not meet CNSA 2.0 requirement for AES-256"
		} else {
			c.QuantumStatus = StatusSymmetricQuantumSafe
			c.ThreatCategory = ThreatPQCReady
			c.Detail = "AES-128-GCM is acceptable under NIST IR 8547; prefer AES-256 for long-term margin"
		}
	default:
		c.QuantumStatus = StatusUnknown
		c.ThreatCategory = ThreatSymmetricGrover
	}
	return c
}

// ClassifyCertPublicKey classifies an X.509 certificate public key algorithm
// and size.
func ClassifyCertPublicKey(alg string, bits int, curve string, policy PolicyProfile) Classification {
	policy = normalizePolicy(policy)
	a := strings.TrimSpace(alg)
	upper := strings.ToUpper(a)
	label := a
	if bits > 0 {
		label = fmt.Sprintf("%s-%d", a, bits)
	} else if curve != "" {
		label = fmt.Sprintf("%s-%s", a, curve)
	}
	c := Classification{Algorithm: label, Role: "public_key", PolicyProfile: policy}

	switch {
	case strings.Contains(upper, "ML-DSA") || strings.Contains(upper, "MLDSA") ||
		strings.Contains(upper, "SLH-DSA") || strings.Contains(upper, "SPHINCS") ||
		strings.Contains(upper, "DILITHIUM") || strings.Contains(upper, "FALCON"):
		c.QuantumStatus = StatusPQCPure
		c.ThreatCategory = ThreatPQCReady
		c.Detail = "post-quantum signature public key"
	case upper == "RSA":
		if bits > 0 && bits < 2048 {
			c.QuantumStatus = StatusClassicallyBroken
			c.ThreatCategory = ThreatClassicalBroken
			c.Detail = fmt.Sprintf("RSA-%d is below the 2048-bit classical minimum", bits)
		} else {
			c.QuantumStatus = StatusQuantumVulnerableSig
			c.ThreatCategory = ThreatSignatureMigration
			c.Detail = "classical RSA public key requires migration to ML-DSA or SLH-DSA"
		}
	case upper == "DSA":
		c.QuantumStatus = StatusClassicallyBroken
		c.ThreatCategory = ThreatClassicalBroken
		c.Detail = "DSA is deprecated classically and vulnerable to quantum attack"
	case upper == "ECDSA" || upper == "ED25519" || upper == "ED448":
		if upper == "ECDSA" && bits > 0 && bits < 256 {
			c.QuantumStatus = StatusClassicallyBroken
			c.ThreatCategory = ThreatClassicalBroken
			c.Detail = fmt.Sprintf("ECDSA key size %d bits is below the 256-bit minimum", bits)
		} else {
			c.QuantumStatus = StatusQuantumVulnerableSig
			c.ThreatCategory = ThreatSignatureMigration
			c.Detail = "classical elliptic-curve public key requires PQC signature migration"
		}
	default:
		c.QuantumStatus = StatusUnknown
		c.ThreatCategory = ThreatSignatureMigration
	}
	return c
}

// ClassifyCertSignature classifies an X.509 signature algorithm string.
func ClassifyCertSignature(sigAlg string, policy PolicyProfile) Classification {
	policy = normalizePolicy(policy)
	s := strings.TrimSpace(sigAlg)
	upper := strings.ToUpper(s)
	c := Classification{Algorithm: s, Role: "signature", PolicyProfile: policy}

	switch {
	case upper == "":
		c.QuantumStatus = StatusUnknown
		c.ThreatCategory = ThreatSignatureMigration
	case strings.Contains(upper, "MD2") || strings.Contains(upper, "MD5") || strings.Contains(upper, "SHA1"):
		c.QuantumStatus = StatusClassicallyBroken
		c.ThreatCategory = ThreatClassicalBroken
		c.Detail = "certificate signature uses a classically broken hash function"
	case strings.Contains(upper, "ML-DSA") || strings.Contains(upper, "MLDSA") || strings.Contains(upper, "SLH-DSA"):
		c.QuantumStatus = StatusPQCPure
		c.ThreatCategory = ThreatPQCReady
		c.Detail = "post-quantum certificate signature"
	case strings.Contains(upper, "RSA") || strings.Contains(upper, "ECDSA") ||
		strings.Contains(upper, "ED25519") || strings.Contains(upper, "DSA"):
		c.QuantumStatus = StatusQuantumVulnerableSig
		c.ThreatCategory = ThreatSignatureMigration
		c.Detail = "classical asymmetric certificate signature requires PQC migration planning"
	default:
		c.QuantumStatus = StatusUnknown
		c.ThreatCategory = ThreatSignatureMigration
	}
	return c
}

// ClassifySSHKex classifies one SSH key-exchange algorithm name.
func ClassifySSHKex(alg string, policy PolicyProfile) Classification {
	policy = normalizePolicy(policy)
	a := strings.TrimSpace(alg)
	lower := strings.ToLower(a)
	c := Classification{Algorithm: a, Role: "kex", PolicyProfile: policy}

	switch {
	case strings.HasPrefix(lower, "mlkem1024"):
		c.QuantumStatus = StatusPQCHybrid
		c.ThreatCategory = ThreatPQCReady
		c.Detail = "SSH ML-KEM-1024 hybrid key exchange satisfies NIST IR 8547 and CNSA 2.0"
	case strings.HasPrefix(lower, "mlkem768") || strings.HasPrefix(lower, "sntrup761"):
		c.QuantumStatus = StatusPQCHybrid
		if policy == PolicyCNSA20 && strings.HasPrefix(lower, "sntrup761") {
			c.ThreatCategory = ThreatHNDLKEX
			c.Detail = "sntrup761 hybrid mitigates HNDL; CNSA 2.0 specifies ML-KEM-1024"
		} else {
			c.ThreatCategory = ThreatPQCReady
			c.Detail = "hybrid post-quantum SSH key exchange mitigates HNDL"
		}
	case strings.Contains(lower, "group1-sha1") || strings.Contains(lower, "group14-sha1") ||
		strings.Contains(lower, "group-exchange-sha1") || strings.HasSuffix(lower, "-sha1"):
		c.QuantumStatus = StatusClassicallyBroken
		c.ThreatCategory = ThreatClassicalBroken
		c.Detail = "SSH key exchange relies on SHA-1 or 1024-bit DH group"
	default:
		c.QuantumStatus = StatusQuantumVulnerableKEX
		c.ThreatCategory = ThreatHNDLKEX
		c.Detail = "classical SSH key exchange is vulnerable to Harvest Now, Decrypt Later"
	}
	return c
}

// ClassifySSHHostKey classifies an SSH host-key algorithm name.
func ClassifySSHHostKey(alg string, policy PolicyProfile) Classification {
	policy = normalizePolicy(policy)
	a := strings.TrimSpace(alg)
	lower := strings.ToLower(a)
	c := Classification{Algorithm: a, Role: "host_key", PolicyProfile: policy}

	switch {
	case lower == "ssh-dss" || lower == "ssh-rsa":
		c.QuantumStatus = StatusClassicallyBroken
		c.ThreatCategory = ThreatClassicalBroken
		c.Detail = "SSH host key algorithm uses deprecated DSA or SHA-1 RSA signatures"
	case strings.Contains(lower, "mldsa") || strings.Contains(lower, "ml-dsa") || strings.Contains(lower, "slh-dsa"):
		c.QuantumStatus = StatusPQCPure
		c.ThreatCategory = ThreatPQCReady
	default:
		c.QuantumStatus = StatusQuantumVulnerableSig
		c.ThreatCategory = ThreatSignatureMigration
		c.Detail = "classical SSH host key requires future PQC signature migration"
	}
	return c
}

// ClassifyDNSSECAlgorithm classifies an RFC 8624 DNSSEC algorithm number.
func ClassifyDNSSECAlgorithm(alg uint8, rsaBits int, policy PolicyProfile) Classification {
	policy = normalizePolicy(policy)
	name := dnssecAlgorithmName(alg)
	if rsaBits > 0 {
		name = fmt.Sprintf("%s-%d", name, rsaBits)
	}
	c := Classification{Algorithm: name, Role: "dnssec", PolicyProfile: policy}

	switch alg {
	case 1, 3, 5, 6, 7:
		c.QuantumStatus = StatusClassicallyBroken
		c.ThreatCategory = ThreatClassicalBroken
		c.Detail = "DNSSEC signing algorithm uses deprecated MD5, DSA, or SHA-1"
	case 8, 10:
		if rsaBits > 0 && rsaBits < 2048 {
			c.QuantumStatus = StatusClassicallyBroken
			c.ThreatCategory = ThreatClassicalBroken
			c.Detail = fmt.Sprintf("DNSSEC RSA-%d key is below the 2048-bit minimum", rsaBits)
		} else {
			c.QuantumStatus = StatusQuantumVulnerableSig
			c.ThreatCategory = ThreatSignatureMigration
			c.Detail = "classical RSA DNSSEC signing algorithm (PQC DNSSEC standards in progress)"
		}
	case 13, 14, 15, 16:
		c.QuantumStatus = StatusQuantumVulnerableSig
		c.ThreatCategory = ThreatSignatureMigration
		c.Detail = "classical elliptic-curve DNSSEC signing algorithm"
	default:
		c.QuantumStatus = StatusUnknown
		c.ThreatCategory = ThreatSignatureMigration
	}
	return c
}

// ClassifyDKIMKey classifies a DKIM key type and bit length.
func ClassifyDKIMKey(keyType string, bits int, policy PolicyProfile) Classification {
	policy = normalizePolicy(policy)
	kt := strings.ToLower(strings.TrimSpace(keyType))
	if kt == "" {
		kt = "rsa"
	}
	label := strings.ToUpper(kt)
	if bits > 0 {
		label = fmt.Sprintf("%s-%d", label, bits)
	}
	c := Classification{Algorithm: label, Role: "dkim", PolicyProfile: policy}

	switch kt {
	case "rsa":
		if bits > 0 && bits < 2048 {
			c.QuantumStatus = StatusClassicallyBroken
			c.ThreatCategory = ThreatClassicalBroken
			c.Detail = fmt.Sprintf("DKIM RSA-%d key is below the 2048-bit minimum", bits)
		} else {
			c.QuantumStatus = StatusQuantumVulnerableSig
			c.ThreatCategory = ThreatSignatureMigration
			c.Detail = "classical RSA DKIM signing key"
		}
	case "ed25519":
		c.QuantumStatus = StatusQuantumVulnerableSig
		c.ThreatCategory = ThreatSignatureMigration
		c.Detail = "classical Ed25519 DKIM signing key"
	default:
		c.QuantumStatus = StatusUnknown
		c.ThreatCategory = ThreatSignatureMigration
	}
	return c
}

// ExtractServicePrimitives derives canonical CryptoPrimitive entries from a
// responding ServiceObservation.
func ExtractServicePrimitives(obs observation.ServiceObservation, policy PolicyProfile) []observation.CryptoPrimitive {
	if obs.State != observation.ServiceResponding {
		return nil
	}
	policy = normalizePolicy(policy)
	target := fmt.Sprintf("%s:%d", obs.Host, obs.Port)
	proto := obs.Protocol
	if proto == "" {
		proto = string(obs.Layer)
	}
	var out []observation.CryptoPrimitive
	e := obs.Evidence

	if e.TLSNegotiatedGroup != "" {
		cl := ClassifyTLSGroup(e.TLSNegotiatedGroup, policy)
		agility := ""
		if e.TLSVersion == "TLS 1.2" {
			agility = "tls12_blocks_mlkem"
		}
		out = append(out, toPrimitive(target, proto, cl, 0, e.TLSNegotiatedGroup, agility))
	}
	if e.CipherSuite != "" {
		cl := ClassifyTLSCipher(e.CipherSuite, policy)
		out = append(out, toPrimitive(target, proto, cl, 0, "", ""))
	}
	if e.LeafPublicKeyAlgorithm != "" {
		cl := ClassifyCertPublicKey(e.LeafPublicKeyAlgorithm, e.LeafPublicKeyBits, e.LeafPublicKeyCurve, policy)
		agility := ""
		if e.CertLifetimeDays > 90 {
			agility = fmt.Sprintf("long_cert_lifetime_%dd", e.CertLifetimeDays)
		}
		out = append(out, toPrimitive(target, proto, cl, e.LeafPublicKeyBits, e.LeafPublicKeyCurve, agility))
	}
	if e.LeafSignatureAlgorithm != "" {
		cl := ClassifyCertSignature(e.LeafSignatureAlgorithm, policy)
		out = append(out, toPrimitive(target, proto, cl, 0, "", ""))
	}

	if len(e.SSHKexAlgorithms) > 0 {
		// Record the strongest PQC KEX if offered, plus any broken or primary classical KEX.
		bestPQC := ""
		for _, alg := range e.SSHKexAlgorithms {
			cl := ClassifySSHKex(alg, policy)
			if cl.QuantumStatus == StatusPQCHybrid || cl.QuantumStatus == StatusPQCPure {
				if bestPQC == "" {
					bestPQC = alg
				}
			}
			if cl.QuantumStatus == StatusClassicallyBroken {
				out = append(out, toPrimitive(target, "ssh", cl, 0, "", ""))
			}
		}
		if bestPQC != "" {
			out = append(out, toPrimitive(target, "ssh", ClassifySSHKex(bestPQC, policy), 0, "", ""))
		} else {
			out = append(out, toPrimitive(target, "ssh", ClassifySSHKex(e.SSHKexAlgorithms[0], policy), 0, "", "ssh_no_pqc_kex"))
		}
	}
	for _, hk := range e.SSHHostKeyAlgorithms {
		cl := ClassifySSHHostKey(hk, policy)
		if cl.QuantumStatus == StatusClassicallyBroken || hk == e.SSHHostKeyAlgorithms[0] {
			out = append(out, toPrimitive(target, "ssh", cl, 0, "", ""))
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if out[i].Role != out[j].Role {
			return out[i].Role < out[j].Role
		}
		return out[i].Algorithm < out[j].Algorithm
	})
	return out
}

func toPrimitive(target, proto string, cl Classification, bits int, curve, agility string) observation.CryptoPrimitive {
	return observation.CryptoPrimitive{
		Target:         target,
		Protocol:       proto,
		Role:           cl.Role,
		Algorithm:      cl.Algorithm,
		KeyBits:        bits,
		Curve:          curve,
		QuantumStatus:  string(cl.QuantumStatus),
		ThreatCategory: string(cl.ThreatCategory),
		PolicyProfile:  string(cl.PolicyProfile),
		AgilitySignal:  agility,
		Detail:         cl.Detail,
	}
}

func normalizePolicy(p PolicyProfile) PolicyProfile {
	if p == "" {
		return PolicyNISTIR8547
	}
	return p
}

func dnssecAlgorithmName(alg uint8) string {
	switch alg {
	case 1:
		return "RSAMD5"
	case 3:
		return "DSA"
	case 5:
		return "RSASHA1"
	case 6:
		return "DSA-NSEC3-SHA1"
	case 7:
		return "RSASHA1-NSEC3-SHA1"
	case 8:
		return "RSASHA256"
	case 10:
		return "RSASHA512"
	case 13:
		return "ECDSAP256SHA256"
	case 14:
		return "ECDSAP384SHA384"
	case 15:
		return "ED25519"
	case 16:
		return "ED448"
	default:
		return fmt.Sprintf("DNSSEC-ALG-%d", alg)
	}
}

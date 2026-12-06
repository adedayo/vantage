package analyse

import (
	"fmt"
	"slices"
	"strings"

	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/pqc"
)

// ServiceCrypto evaluates one or more service probe observations for PQC
// readiness, classical weaknesses, and cryptographic agility under policy.
func ServiceCrypto(o Origin, observations []observation.ServiceObservation, policy pqc.PolicyProfile) ([]finding.Finding, *observation.Crypto) {
	if policy == "" {
		policy = pqc.PolicyNISTIR8547
	}
	cryptoObs := &observation.Crypto{
		Target:        o.Target,
		PolicyProfile: string(policy),
		Services:      observations,
	}
	var findings []finding.Finding

	for _, obs := range observations {
		if obs.State != observation.ServiceResponding {
			continue
		}
		endpoint := fmt.Sprintf("%s:%d", obs.Host, obs.Port)
		prims := pqc.ExtractServicePrimitives(obs, policy)
		cryptoObs.Primitives = append(cryptoObs.Primitives, prims...)
		e := obs.Evidence

		// --- TLS / STARTTLS / HTTPS ---
		if e.TLSVersion != "" || e.CipherSuite != "" || e.TLSNegotiatedGroup != "" {
			if e.TLSVersion == "TLS 1.0" || e.TLSVersion == "TLS 1.1" || e.TLSVersion == "SSL 3.0" {
				findings = append(findings, cryptoFinding("SURF-CRYPTO-003", o.Target,
					fmt.Sprintf("%s negotiated obsolete protocol %s.", endpoint, e.TLSVersion),
					finding.Evidence{Kind: "tls-handshake", Name: endpoint, Value: e.TLSVersion}))
			}

			if e.CipherSuite != "" {
				cc := pqc.ClassifyTLSCipher(e.CipherSuite, policy)
				switch cc.QuantumStatus {
				case pqc.StatusClassicallyBroken, pqc.StatusQuantumVulnerableKEX:
					findings = append(findings, cryptoFinding("SURF-CRYPTO-003", o.Target,
						fmt.Sprintf("%s negotiated weak cipher suite %s (%s).", endpoint, e.CipherSuite, cc.Detail),
						finding.Evidence{Kind: "tls-handshake", Name: endpoint, Value: e.CipherSuite}))
				case pqc.StatusSymmetricQuantumWeak:
					findings = append(findings, cryptoFinding("SURF-CRYPTO-004", o.Target,
						fmt.Sprintf("%s negotiated %s under policy %s (%s).", endpoint, e.CipherSuite, policy, cc.Detail),
						finding.Evidence{Kind: "tls-handshake", Name: endpoint, Value: e.CipherSuite}))
				}
			}

			if e.TLSVersion == "TLS 1.2" && !slices.Contains(e.TLSSupportedVersions, "TLS 1.3") {
				findings = append(findings, cryptoFinding("SURF-CRYPTO-002", o.Target,
					fmt.Sprintf("%s negotiated TLS 1.2 without TLS 1.3 support, blocking ML-KEM hybrid key exchange.", endpoint),
					finding.Evidence{Kind: "tls-handshake", Name: endpoint, Value: e.TLSVersion}))
			}

			// Flag HNDL exposure when PQC KEX was explicitly rejected or a classical group was negotiated.
			if (e.TLSPQCSupported != nil && !*e.TLSPQCSupported) ||
				(e.TLSNegotiatedGroup != "" && pqc.ClassifyTLSGroup(e.TLSNegotiatedGroup, policy).QuantumStatus == pqc.StatusQuantumVulnerableKEX) {
				groupDesc := e.TLSNegotiatedGroup
				if groupDesc == "" {
					groupDesc = "classical key exchange"
				}
				findings = append(findings, cryptoFinding("SURF-CRYPTO-001", o.Target,
					fmt.Sprintf("%s negotiated %s without post-quantum hybrid key exchange.", endpoint, groupDesc),
					finding.Evidence{Kind: "tls-handshake", Name: endpoint, Value: groupDesc}))
			}

			if e.LeafPublicKeyAlgorithm != "" {
				pkc := pqc.ClassifyCertPublicKey(e.LeafPublicKeyAlgorithm, e.LeafPublicKeyBits, e.LeafPublicKeyCurve, policy)
				switch pkc.QuantumStatus {
				case pqc.StatusClassicallyBroken:
					findings = append(findings, cryptoFinding("SURF-CRYPTO-006", o.Target,
						fmt.Sprintf("%s certificate uses weak key %s (%s).", endpoint, pkc.Algorithm, pkc.Detail),
						finding.Evidence{Kind: "x509-certificate", Name: endpoint, Value: pkc.Algorithm}))
				case pqc.StatusQuantumVulnerableSig:
					findings = append(findings, cryptoFinding("SURF-CRYPTO-005", o.Target,
						fmt.Sprintf("%s certificate uses classical public key %s.", endpoint, pkc.Algorithm),
						finding.Evidence{Kind: "x509-certificate", Name: endpoint, Value: pkc.Algorithm}))
				}
			}

			if e.LeafSignatureAlgorithm != "" {
				sc := pqc.ClassifyCertSignature(e.LeafSignatureAlgorithm, policy)
				if sc.QuantumStatus == pqc.StatusClassicallyBroken {
					findings = append(findings, cryptoFinding("SURF-CRYPTO-006", o.Target,
						fmt.Sprintf("%s certificate uses broken signature algorithm %s.", endpoint, e.LeafSignatureAlgorithm),
						finding.Evidence{Kind: "x509-certificate", Name: endpoint, Value: e.LeafSignatureAlgorithm}))
				}
			}

			if e.CertLifetimeDays > 90 {
				findings = append(findings, cryptoFinding("SURF-CRYPTO-007", o.Target,
					fmt.Sprintf("%s certificate validity is %d days (exceeds 90-day crypto-agility guideline).", endpoint, e.CertLifetimeDays),
					finding.Evidence{Kind: "x509-certificate", Name: endpoint, Value: fmt.Sprintf("%d days", e.CertLifetimeDays)}))
			}
		}

		// --- SSH KEXINIT ---
		if obs.Layer == observation.ServiceLayerSSH || len(e.SSHKexAlgorithms) > 0 {
			if e.SSHPQCSupported != nil && !*e.SSHPQCSupported {
				findings = append(findings, cryptoFinding("SURF-CRYPTO-008", o.Target,
					fmt.Sprintf("%s SSH KEXINIT offers only classical key exchange (%s).", endpoint, strings.Join(e.SSHKexAlgorithms, ", ")),
					finding.Evidence{Kind: "ssh-kexinit", Name: endpoint, Value: strings.Join(e.SSHKexAlgorithms, ",")}))
			}
			var brokenSSH []string
			for _, alg := range e.SSHKexAlgorithms {
				if pqc.ClassifySSHKex(alg, policy).QuantumStatus == pqc.StatusClassicallyBroken {
					brokenSSH = append(brokenSSH, alg)
				}
			}
			for _, hk := range e.SSHHostKeyAlgorithms {
				if pqc.ClassifySSHHostKey(hk, policy).QuantumStatus == pqc.StatusClassicallyBroken {
					brokenSSH = append(brokenSSH, hk)
				}
			}
			if len(brokenSSH) > 0 {
				findings = append(findings, cryptoFinding("SURF-CRYPTO-009", o.Target,
					fmt.Sprintf("%s SSH server advertises weak algorithms: %s.", endpoint, strings.Join(brokenSSH, ", ")),
					finding.Evidence{Kind: "ssh-kexinit", Name: endpoint, Value: strings.Join(brokenSSH, ",")}))
			}
		}
	}

	return findings, cryptoObs
}

// DNSAndDKIMCrypto extracts cryptographic inventory primitives and PQC
// migration inventory findings from parsed DNSSEC and DKIM records.
func DNSAndDKIMCrypto(o Origin, zone *DNSSECZone, dkimKeys []DKIMKey, policy pqc.PolicyProfile) ([]finding.Finding, []observation.CryptoPrimitive) {
	if policy == "" {
		policy = pqc.PolicyNISTIR8547
	}
	var (
		findings   []finding.Finding
		primitives []observation.CryptoPrimitive
		classical  []string
	)

	if zone != nil {
		for _, k := range zone.Keys {
			rsaBits := k.KeyBits()
			cl := pqc.ClassifyDNSSECAlgorithm(k.Algorithm, rsaBits, policy)
			primitives = append(primitives, observation.CryptoPrimitive{
				Target:         o.Target,
				Protocol:       "dnssec",
				Role:           "dnssec",
				Algorithm:      cl.Algorithm,
				KeyBits:        rsaBits,
				QuantumStatus:  string(cl.QuantumStatus),
				ThreatCategory: string(cl.ThreatCategory),
				PolicyProfile:  string(policy),
				Detail:         cl.Detail,
			})
			if cl.QuantumStatus == pqc.StatusQuantumVulnerableSig {
				classical = append(classical, fmt.Sprintf("DNSSEC %s (tag %d)", cl.Algorithm, k.KeyTag))
			}
		}
	}

	for _, dk := range dkimKeys {
		if !dk.Valid || dk.Revoked {
			continue
		}
		cl := pqc.ClassifyDKIMKey(dk.KeyType, dk.Bits, policy)
		primitives = append(primitives, observation.CryptoPrimitive{
			Target:         fmt.Sprintf("%s._domainkey.%s", dk.Selector, o.Target),
			Protocol:       "dkim",
			Role:           "dkim",
			Algorithm:      cl.Algorithm,
			KeyBits:        dk.Bits,
			QuantumStatus:  string(cl.QuantumStatus),
			ThreatCategory: string(cl.ThreatCategory),
			PolicyProfile:  string(policy),
			Detail:         cl.Detail,
		})
		if cl.QuantumStatus == pqc.StatusQuantumVulnerableSig {
			classical = append(classical, fmt.Sprintf("DKIM %s (%s)", cl.Algorithm, dk.Selector))
		}
	}

	if len(classical) > 0 {
		findings = append(findings, cryptoFinding("SURF-CRYPTO-010", o.Target,
			fmt.Sprintf("Domain publishes classical asymmetric DNS/email keys: %s.", strings.Join(classical, ", ")),
			finding.Evidence{Kind: "dns-record", Name: o.Target, Value: strings.Join(classical, "; ")}))
	}

	return findings, primitives
}

func cryptoFinding(id, target, desc string, ev ...finding.Evidence) finding.Finding {
	f := finding.New(id, target, ev...)
	if desc != "" {
		f.Description = desc
	}
	return f
}

package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/adedayo/vantage/pkg/observation"
)

// pqcTLSGroups lists the NIST ML-KEM hybrid TLS 1.3 key-exchange groups
// supported natively by Go's crypto/tls standard library.
var pqcTLSGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
}

// isPQCTLSGroup reports whether curveID is a post-quantum or hybrid PQC key
// exchange group.
func isPQCTLSGroup(curveID tls.CurveID) bool {
	return slices.Contains(pqcTLSGroups, curveID)
}

// populateTLSCryptoEvidence extracts negotiated key-exchange group, certificate
// public key/signature algorithms, chain signature algorithms, and certificate
// lifetime (crypto-agility signal) from a completed TLS handshake.
func populateTLSCryptoEvidence(e *observation.ServiceEvidence, state tls.ConnectionState) {
	if e == nil {
		return
	}
	versionName := tls.VersionName(state.Version)
	if versionName != "" && !slices.Contains(e.TLSSupportedVersions, versionName) {
		e.TLSSupportedVersions = append(e.TLSSupportedVersions, versionName)
	}
	if state.CurveID != 0 {
		groupName := state.CurveID.String()
		e.TLSNegotiatedGroup = groupName
		if !slices.Contains(e.TLSNegotiatedGroups, groupName) {
			e.TLSNegotiatedGroups = append(e.TLSNegotiatedGroups, groupName)
		}
		if isPQCTLSGroup(state.CurveID) {
			supported := true
			e.TLSPQCSupported = &supported
		}
	}
	if len(state.PeerCertificates) == 0 {
		return
	}

	leaf := state.PeerCertificates[0]
	populateLeafKeyMetadata(e, leaf)
	e.LeafSignatureAlgorithm = leaf.SignatureAlgorithm.String()
	if !leaf.NotBefore.IsZero() && !leaf.NotAfter.IsZero() && leaf.NotAfter.After(leaf.NotBefore) {
		e.CertLifetimeDays = int(leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24)
	}

	seenSigs := make(map[string]bool, len(state.PeerCertificates))
	var chainSigs []string
	for _, cert := range state.PeerCertificates {
		sig := cert.SignatureAlgorithm.String()
		if sig != "" && !seenSigs[sig] {
			seenSigs[sig] = true
			chainSigs = append(chainSigs, sig)
		}
	}
	e.ChainSignatureAlgorithms = chainSigs
}

func populateLeafKeyMetadata(e *observation.ServiceEvidence, cert *x509.Certificate) {
	e.LeafPublicKeyAlgorithm = cert.PublicKeyAlgorithm.String()
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		e.LeafPublicKeyBits = pub.N.BitLen()
	case *ecdsa.PublicKey:
		if pub.Curve != nil {
			params := pub.Params()
			e.LeafPublicKeyBits = params.BitSize
			e.LeafPublicKeyCurve = params.Name
		}
	case ed25519.PublicKey:
		e.LeafPublicKeyBits = 256
		e.LeafPublicKeyCurve = "Ed25519"
	}
}

// probeTLSCapabilities performs at most two bounded, scope-enforced follow-up
// TLS handshakes to definitively establish:
//  1. Whether the server accepts hybrid PQC key exchange when offered exclusively.
//  2. Whether the server supports TLS 1.3 when the initial handshake landed on TLS 1.2.
func probeTLSCapabilities(ctx context.Context, target Target, opts TLSOptions, baseConfig *tls.Config, e *observation.ServiceEvidence) {
	if e == nil || opts.Dialer == nil {
		return
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	// Probe 1: Check PQC hybrid KEX support explicitly if not already negotiated.
	if e.TLSPQCSupported == nil {
		pqcCfg := baseConfig.Clone()
		pqcCfg.MinVersion = tls.VersionTLS13
		pqcCfg.MaxVersion = tls.VersionTLS13
		pqcCfg.CurvePreferences = append([]tls.CurveID(nil), pqcTLSGroups...)
		state, ok := attemptTLSHandshake(ctx, opts.Dialer, target, timeout, pqcCfg)
		if ok && isPQCTLSGroup(state.CurveID) {
			supported := true
			e.TLSPQCSupported = &supported
			groupName := state.CurveID.String()
			if !slices.Contains(e.TLSNegotiatedGroups, groupName) {
				e.TLSNegotiatedGroups = append(e.TLSNegotiatedGroups, groupName)
			}
			vName := tls.VersionName(state.Version)
			if vName != "" && !slices.Contains(e.TLSSupportedVersions, vName) {
				e.TLSSupportedVersions = append(e.TLSSupportedVersions, vName)
			}
		} else {
			supported := false
			e.TLSPQCSupported = &supported
		}
	}

	// Probe 2: If initial handshake negotiated TLS 1.2 and TLS 1.3 has not been
	// seen, test TLS 1.3 directly so TLS 1.2-only endpoints are identified accurately.
	if !slices.Contains(e.TLSSupportedVersions, "TLS 1.3") && strings.Contains(e.TLSVersion, "1.2") {
		tls13Cfg := baseConfig.Clone()
		tls13Cfg.MinVersion = tls.VersionTLS13
		tls13Cfg.MaxVersion = tls.VersionTLS13
		if state, ok := attemptTLSHandshake(ctx, opts.Dialer, target, timeout, tls13Cfg); ok {
			vName := tls.VersionName(state.Version)
			if vName != "" && !slices.Contains(e.TLSSupportedVersions, vName) {
				e.TLSSupportedVersions = append(e.TLSSupportedVersions, vName)
			}
			if state.CurveID != 0 {
				gName := state.CurveID.String()
				if !slices.Contains(e.TLSNegotiatedGroups, gName) {
					e.TLSNegotiatedGroups = append(e.TLSNegotiatedGroups, gName)
				}
				if isPQCTLSGroup(state.CurveID) {
					supported := true
					e.TLSPQCSupported = &supported
				}
			}
		}
	}
}

func attemptTLSHandshake(ctx context.Context, dialer Dialer, target Target, timeout time.Duration, cfg *tls.Config) (tls.ConnectionState, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialer.DialContext(probeCtx, transportTCP, net.JoinHostPort(target.Host, portString(target.Port)))
	if err != nil {
		return tls.ConnectionState{}, false
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		return tls.ConnectionState{}, false
	}
	state := tlsConn.ConnectionState()
	_ = tlsConn.Close()
	return state, true
}

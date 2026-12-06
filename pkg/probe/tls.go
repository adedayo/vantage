package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/adedayo/vantage/pkg/observation"
)

// TLSOptions configures a single TLS handshake. Config is cloned before the
// probe changes its server name, so a caller's policy is never mutated.
type TLSOptions struct {
	Dialer     Dialer
	Timeout    time.Duration
	Profile    string
	Now        func() time.Time
	TLSConfig  *tls.Config
	ServerName string
	// IdentityOnly captures a peer certificate without using hostname
	// validation during the handshake. Chain and hostname checks are then
	// recorded separately as evidence.
	IdentityOnly bool
	// ProbeCrypto runs up to two bounded follow-up handshakes to definitively
	// establish hybrid PQC KEX support and TLS 1.3 vs TLS 1.2 capability.
	ProbeCrypto bool
}

// TLS performs one bounded TLS handshake and records only certificate summary
// data, never certificate bytes or application payload.
func TLS(ctx context.Context, target Target, opts TLSOptions) observation.ServiceObservation {
	observedAt := time.Now
	if opts.Now != nil {
		observedAt = opts.Now
	}
	profile := opts.Profile
	if profile == "" {
		profile = DefaultProfile
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	result := observation.ServiceObservation{
		Host: target.Host, Port: target.Port, Transport: transportTCP,
		Protocol: target.Protocol, Service: target.Service, Layer: observation.ServiceLayerTLS,
		State: observation.ServiceUnknown, ObservedAt: observedAt(),
		ProbeProfile: profile,
	}
	if result.Protocol == "" {
		result.Protocol = "tls"
	}
	if target.Host == "" || target.Port == 0 {
		result.Evidence.Error = errInvalidServiceTarget
		return result
	}
	if opts.Dialer == nil {
		opts.Dialer = &net.Dialer{}
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.TLSConfig != nil {
		config = opts.TLSConfig.Clone()
	}
	if config.MinVersion < tls.VersionTLS12 {
		config.MinVersion = tls.VersionTLS12
	}
	serverName := opts.ServerName
	if serverName == "" {
		serverName = target.Host
	}
	config.ServerName = serverName
	if opts.IdentityOnly {
		config.InsecureSkipVerify = true
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := opts.Dialer.DialContext(probeCtx, transportTCP, net.JoinHostPort(target.Host, portString(target.Port)))
	if err != nil {
		result.Evidence.Error = boundedError(err)
		if connectionRefused(err) {
			result.State = observation.ServiceNotResponding
			result.Evidence.ResponseClass = responseTCPRefused
		}
		return result
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, config)
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		result.Evidence.Error = boundedError(err)
		result.Evidence.ResponseClass = "tls_handshake_failed"
		return result
	}
	state := tlsConn.ConnectionState()
	result.State = observation.ServiceResponding
	result.Evidence.Address = conn.RemoteAddr().String()
	result.Evidence.ResponseClass = "tls_handshake"
	result.Evidence.TLSVersion = tls.VersionName(state.Version)
	result.Evidence.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	result.Evidence.SNI = serverName
	populateTLSCryptoEvidence(&result.Evidence, state)
	if len(state.PeerCertificates) > 0 {
		certificate := state.PeerCertificates[0]
		result.Evidence.CertificateSubject = printable(certificate.Subject.String(), 256)
		result.Evidence.CertificateIssuer = printable(certificate.Issuer.String(), 256)
		result.Evidence.CertificateExpiry = certificate.NotAfter.UTC().Format(time.RFC3339)
		if opts.IdentityOnly {
			identityEvidence(&result.Evidence, certificate, serverName, config.RootCAs, result.ObservedAt)
		}
	}
	if opts.IdentityOnly || opts.ProbeCrypto {
		_ = tlsConn.Close()
	}
	if opts.ProbeCrypto {
		probeTLSCapabilities(ctx, target, opts, config, &result.Evidence)
	}
	return result
}

func identityEvidence(e *observation.ServiceEvidence, cert *x509.Certificate, serverName string,
	roots *x509.CertPool, now time.Time) {
	e.CertificateNotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	names := make([]string, len(cert.DNSNames))
	for i, name := range cert.DNSNames {
		names[i] = strings.ToLower(strings.TrimSuffix(printable(name, 253), "."))
	}
	sort.Strings(names)
	e.CertificateNameCount = len(names)
	if len(names) > 100 {
		names = names[:100]
	}
	e.CertificateNames = names

	covered := cert.VerifyHostname(serverName) == nil
	e.CertificateCoversSNI = &covered
	fingerprint := sha256.Sum256(cert.Raw)
	e.CertificateFingerprint = fmt.Sprintf("%x", fingerprint)

	_, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now})
	valid := err == nil
	e.CertificateChainValid = &valid
	if err != nil {
		e.CertificateChainError = chainErrorClass(err, now)
	}
}

func chainErrorClass(err error, now time.Time) string {
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		if invalid.Reason == x509.Expired {
			if invalid.Cert != nil && invalid.Cert.NotBefore.After(now) {
				return "not_yet_valid"
			}
			return "expired"
		}
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return "unknown_authority"
	}
	return "other"
}

func portString(port uint16) string {
	return fmt.Sprint(port)
}

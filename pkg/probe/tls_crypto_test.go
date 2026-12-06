package probe_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/probe"
)

func selfSignedCert(t *testing.T, validDays int) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startTLSServer(t *testing.T, cfg *tls.Config) (string, uint16, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen tls: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected addr type %T", ln.Addr())
	}
	return "127.0.0.1", uint16(addr.Port), func() {
		_ = ln.Close()
		<-done
	}
}

func TestTLSCryptoProbeDetectsHybridPQC(t *testing.T) {
	cert := selfSignedCert(t, 60)
	host, port, stop := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	defer stop()

	obs := probe.TLS(context.Background(), probe.Target{Host: host, Port: port}, probe.TLSOptions{
		IdentityOnly: true,
		ProbeCrypto:  true,
		ServerName:   "localhost",
	})
	if obs.State != observation.ServiceResponding {
		t.Fatalf("state = %q, err = %q", obs.State, obs.Evidence.Error)
	}
	if obs.Evidence.TLSNegotiatedGroup != "X25519MLKEM768" {
		t.Fatalf("negotiated group = %q, want X25519MLKEM768", obs.Evidence.TLSNegotiatedGroup)
	}
	if obs.Evidence.TLSPQCSupported == nil || !*obs.Evidence.TLSPQCSupported {
		t.Fatalf("TLSPQCSupported = %v, want true", obs.Evidence.TLSPQCSupported)
	}
	if obs.Evidence.LeafPublicKeyAlgorithm != "ECDSA" || obs.Evidence.LeafPublicKeyBits != 256 {
		t.Fatalf("leaf key = %s/%d, want ECDSA/256", obs.Evidence.LeafPublicKeyAlgorithm, obs.Evidence.LeafPublicKeyBits)
	}
	if obs.Evidence.CertLifetimeDays < 59 || obs.Evidence.CertLifetimeDays > 61 {
		t.Fatalf("cert lifetime days = %d, want ~60", obs.Evidence.CertLifetimeDays)
	}
}

func TestTLSCryptoProbeDetectsClassicalOnlyTLS13(t *testing.T) {
	cert := selfSignedCert(t, 365)
	host, port, stop := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	defer stop()

	obs := probe.TLS(context.Background(), probe.Target{Host: host, Port: port}, probe.TLSOptions{
		IdentityOnly: true,
		ProbeCrypto:  true,
		ServerName:   "localhost",
	})
	if obs.State != observation.ServiceResponding {
		t.Fatalf("state = %q, err = %q", obs.State, obs.Evidence.Error)
	}
	if obs.Evidence.TLSNegotiatedGroup != "X25519" {
		t.Fatalf("negotiated group = %q, want X25519", obs.Evidence.TLSNegotiatedGroup)
	}
	if obs.Evidence.TLSPQCSupported == nil || *obs.Evidence.TLSPQCSupported {
		t.Fatalf("TLSPQCSupported = %v, want false", obs.Evidence.TLSPQCSupported)
	}
	if obs.Evidence.CertLifetimeDays < 364 {
		t.Fatalf("cert lifetime days = %d, want >= 364", obs.Evidence.CertLifetimeDays)
	}
}

func TestTLSCryptoProbeDetectsTLS12Only(t *testing.T) {
	cert := selfSignedCert(t, 90)
	host, port, stop := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	defer stop()

	obs := probe.TLS(context.Background(), probe.Target{Host: host, Port: port}, probe.TLSOptions{
		IdentityOnly: true,
		ProbeCrypto:  true,
		ServerName:   "localhost",
	})
	if obs.State != observation.ServiceResponding {
		t.Fatalf("state = %q, err = %q", obs.State, obs.Evidence.Error)
	}
	if obs.Evidence.TLSVersion != "TLS 1.2" {
		t.Fatalf("tls version = %q, want TLS 1.2", obs.Evidence.TLSVersion)
	}
	if obs.Evidence.TLSPQCSupported == nil || *obs.Evidence.TLSPQCSupported {
		t.Fatalf("TLSPQCSupported = %v, want false", obs.Evidence.TLSPQCSupported)
	}
}

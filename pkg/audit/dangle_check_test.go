package audit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	vantage "github.com/adedayo/vantage/pkg"
	"github.com/adedayo/vantage/pkg/discovery"
	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/netattr"
	"github.com/adedayo/vantage/pkg/observation"
)

const dangleTestAddress = "192.0.2.10"

type dangleTestRangeStore struct {
	data []byte
}

func (s dangleTestRangeStore) Get(_ context.Context, url string) ([]byte, time.Time, bool) {
	if url != "https://ip-ranges.amazonaws.com/ip-ranges.json" {
		return nil, time.Time{}, false
	}
	return s.data, time.Now(), true
}

func (dangleTestRangeStore) Put(context.Context, string, []byte, time.Time) error {
	return nil
}

type dangleBlockedHTTP struct{}

func (dangleBlockedHTTP) Do(*http.Request) (*http.Response, error) {
	return nil, errors.New("test blocks provider range fetch")
}

type dangleRouteDialer struct {
	mu       sync.Mutex
	ports    map[string]string
	requests []string
}

func (d *dangleRouteDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.requests = append(d.requests, address)
	d.mu.Unlock()

	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	endpoint, ok := d.ports[port]
	if !ok {
		return nil, errors.New("test dialer received an unexpected port")
	}
	return (&net.Dialer{}).DialContext(ctx, network, endpoint)
}

func (d *dangleRouteDialer) calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.requests...)
}

func TestAddressCheckFindsTrustedForeignCertificateWithoutLeavingScope(t *testing.T) {
	for _, tc := range []struct {
		name       string
		certNames  []string
		wantID     string
		discovered bool
		active     bool
	}{
		{name: "foreign identity", certNames: []string{"other.example.net"}, wantID: "SURF-DANGLE-001"},
		{name: "owner identity", certNames: []string{"www.example.test"}},
		{name: "passively discovered foreign identity", certNames: []string{"other.example.net"}, wantID: "SURF-DANGLE-001", discovered: true},
		{name: "actively discovered foreign identity", certNames: []string{"other.example.net"}, wantID: "SURF-DANGLE-001", discovered: true, active: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := dangleZone(t)
			certificate, roots := dangleCertificate(t, tc.certNames)

			tlsListener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			serverNames := make(chan string, 1)
			tlsConfig := &tls.Config{
				Certificates: []tls.Certificate{certificate},
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					serverNames <- hello.ServerName
					return nil, nil
				},
			}
			tlsServer := tls.NewListener(tlsListener, tlsConfig)
			go func() {
				conn, acceptErr := tlsServer.Accept()
				if acceptErr != nil {
					return
				}
				tlsConn, ok := conn.(*tls.Conn)
				if !ok {
					_ = conn.Close()
					return
				}
				_ = tlsConn.Handshake()
				_ = tlsConn.Close()
			}()
			t.Cleanup(func() { _ = tlsServer.Close() })

			requestHost := make(chan string, 1)
			httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestHost <- r.Host
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(httpServer.Close)
			httpURL, err := url.Parse(httpServer.URL)
			require.NoError(t, err)

			dialer := &dangleRouteDialer{ports: map[string]string{
				"443": tlsListener.Addr().String(),
				"80":  httpURL.Host,
			}}
			originalAttribution := attributeAddress
			attributeAddress = func(_ netattr.Set, address netip.Addr) netattr.Attribution {
				return netattr.Attribution{
					Address: address, Provider: "Amazon Web Services", Service: "EC2",
					Services: []string{"EC2"}, Region: "us-east-1",
					Prefix: netip.MustParsePrefix("192.0.2.0/24"),
				}
			}
			t.Cleanup(func() { attributeAddress = originalAttribution })

			ranges, err := json.Marshal(struct {
				Prefixes []map[string]string `json:"prefixes"`
			}{Prefixes: []map[string]string{{
				"ip_prefix": "1.1.1.0/24", "region": "us-east-1", "service": "EC2",
			}}})
			require.NoError(t, err)
			cache := NewCacheWithHTTP(resolver, dangleBlockedHTTP{}).
				WithRangeStore(dangleTestRangeStore{data: ranges})
			var out Outcome
			if tc.discovered {
				sources := []discovery.Source{}
				options := discovery.Options{}
				if tc.active {
					options.Active, options.Budget = true, 1
				} else {
					sources = append(sources, discoveredTestSource{names: []string{"www.example.test"}})
				}
				assessor, createErr := NewAssessor(resolver,
					WithHTTPClient(dangleBlockedHTTP{}),
					WithRangeStore(dangleTestRangeStore{data: ranges}),
					WithDialer(dialer), WithRootCAs(roots), WithDiscoverySources(sources))
				require.NoError(t, createErr)
				result, assessErr := assessor.Assess(context.Background(), Request{
					Targets: []string{"example.test"}, Selection: Selection{Only: []string{"dangle"}},
					Discover: true, Discovery: options,
				})
				err = assessErr
				require.NoError(t, err)
				out.Findings = result.Findings
				for _, check := range result.Checks {
					if check.Check == "dangle" {
						out.State, out.Observation = check.State, check.Observation
					}
				}
			} else {
				out, err = addressCheck().Run(context.Background(), Target{
					Domain: "example.test", Hosts: []string{"www.example.test"},
					HostSources: map[string]string{"www.example.test": "host"},
					Cache:       cache, Dialer: dialer, RootCAs: roots,
				})
			}
			require.NoError(t, err)
			assert.Equal(t, finding.StateOK, out.State)
			if tc.wantID != "" {
				require.Len(t, out.Findings, 1)
				assert.Equal(t, tc.wantID, out.Findings[0].ID)
			} else {
				assert.Empty(t, out.Findings)
			}

			select {
			case got := <-serverNames:
				assert.Equal(t, "www.example.test", got)
			case <-time.After(time.Second):
				t.Fatal("TLS probe did not send the audited name as SNI")
			}
			select {
			case got := <-requestHost:
				assert.Equal(t, "www.example.test", got)
			case <-time.After(time.Second):
				t.Fatal("HTTP probe did not send the audited name as Host")
			}
			require.Len(t, dialer.calls(), 2)
			for _, endpoint := range dialer.calls() {
				host, _, err := net.SplitHostPort(endpoint)
				require.NoError(t, err)
				assert.Equal(t, dangleTestAddress, host)
			}
			require.NotNil(t, out.Observation.Addresses)
			require.Len(t, out.Observation.Addresses.Probes, 1)
			wantSource := "host"
			if tc.discovered {
				wantSource = "passive-test"
				if tc.active {
					wantSource = "generated"
				}
			}
			assert.Equal(t, wantSource, out.Observation.Addresses.Probes[0].Source)
		})
	}
}

func TestAddressProviderClassUsesEveryMatchingAWSService(t *testing.T) {
	assert.Equal(t, "shared-edge", providerClass(netattr.Attribution{
		Provider: "Amazon Web Services", Services: []string{"AMAZON", "EC2", "CLOUDFRONT"},
	}))
	assert.Equal(t, "dedicated", providerClass(netattr.Attribution{
		Provider: "Amazon Web Services", Services: []string{"AMAZON", "EC2"},
	}))
	assert.Equal(t, "provider-service", providerClass(netattr.Attribution{
		Provider: "Amazon Web Services", Services: []string{"AMAZON"},
	}))
}

func TestAddressProbeBudgetAndPerNameCapRetainSkippedPairs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	t.Run("pair budget", func(t *testing.T) {
		obs := &observation.Addresses{Probes: []observation.AddressProbe{
			{Host: "a.example.test", Address: netip.MustParseAddr("192.0.2.10"), Class: "dedicated"},
			{Host: "b.example.test", Address: netip.MustParseAddr("192.0.2.11"), Class: "dedicated"},
		}}
		probeAddressCandidates(ctx, Target{ProbeAddressBudget: 1}, obs)
		assert.True(t, obs.Probes[0].Probed)
		assert.Equal(t, "budget", obs.Probes[1].Skipped)
		assert.Contains(t, probeWarnings(*obs)[0], "1 address pairs exceeded the probe budget")
	})

	t.Run("per-name cap", func(t *testing.T) {
		obs := &observation.Addresses{}
		for i := 10; i < 19; i++ {
			obs.Probes = append(obs.Probes, observation.AddressProbe{
				Host: "www.example.test", Address: netip.MustParseAddr(
					fmt.Sprintf("192.0.2.%d", i)), Class: "dedicated",
			})
		}
		probeAddressCandidates(ctx, Target{}, obs)
		for i := 0; i < maxAddressesPerName; i++ {
			assert.True(t, obs.Probes[i].Probed)
		}
		assert.Equal(t, "per-name-cap", obs.Probes[maxAddressesPerName].Skipped)
		assert.Contains(t, probeWarnings(*obs)[0], "1 address pairs exceeded the per-name cap")
	})

	t.Run("provider service is retained but not contacted", func(t *testing.T) {
		obs := &observation.Addresses{Probes: []observation.AddressProbe{{
			Host: "service.example.test", Address: netip.MustParseAddr("192.0.2.20"),
			Class: "provider-service",
		}}}
		probeAddressCandidates(context.Background(), Target{}, obs)
		assert.False(t, obs.Probes[0].Probed)
		assert.Equal(t, "provider-service", obs.Probes[0].Skipped)
		assert.Nil(t, obs.Probes[0].TLS)
		assert.Nil(t, obs.Probes[0].HTTP)
	})
}

func dangleZone(t *testing.T) vantage.Resolver {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		message := new(dns.Msg)
		message.SetReply(r)
		question := r.Question[0]
		if question.Name == "www.example.test." {
			if question.Qtype == dns.TypeA {
				message.Answer = append(message.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP(dangleTestAddress).To4(),
				})
			}
		} else if question.Name != "example.test." {
			message.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(message)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return vantage.NewClient(vantage.Config{Servers: []string{conn.LocalAddr().String()}})
}

func dangleCertificate(t *testing.T, names []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dangle test root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test leaf"},
		DNSNames: names, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	require.NoError(t, err)
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
	require.NoError(t, err)
	certificate.Leaf, err = x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return certificate, roots
}

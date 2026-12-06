package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	vantage "github.com/adedayo/vantage/pkg"
	"github.com/adedayo/vantage/pkg/observation"
)

// HTTPDoer is injectable so a consumer can enforce scope at the transport.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// HTTPOptions configures a bounded, read-only HTTP request.
type HTTPOptions struct {
	Client       HTTPDoer
	Dialer       Dialer
	Timeout      time.Duration
	Profile      string
	Now          func() time.Time
	HostHeader   string
	UserAgent    string
	MaxBodyBytes int64
}

// HTTP performs one GET request to the declared endpoint. The response body
// is bounded and discarded; only response metadata enters the observation.
func HTTP(ctx context.Context, target Target, opts HTTPOptions) observation.ServiceObservation {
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
		Protocol: target.Protocol, Service: target.Service, Layer: observation.ServiceLayerHTTP,
		State: observation.ServiceUnknown, ObservedAt: observedAt(),
		ProbeProfile: profile,
	}
	if result.Protocol == "" {
		result.Protocol = protocolHTTP
	}
	if target.Host == "" || target.Port == 0 {
		result.Evidence.Error = errInvalidServiceTarget
		return result
	}
	scheme := protocolHTTP
	if result.Protocol == protocolHTTPS {
		scheme = protocolHTTPS
	}
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet,
		(&url.URL{Scheme: scheme, Host: net.JoinHostPort(target.Host, fmt.Sprint(target.Port)), Path: "/"}).String(), nil)
	if err != nil {
		result.Evidence.Error = boundedError(err)
		if connectionRefused(err) {
			result.State = observation.ServiceNotResponding
			result.Evidence.ResponseClass = responseTCPRefused
		}
		return result
	}
	if opts.HostHeader != "" {
		request.Host = opts.HostHeader
	}
	if opts.UserAgent != "" {
		request.Header.Set("User-Agent", opts.UserAgent)
	}
	client := opts.Client
	if client == nil {
		httpOpts := vantage.HTTPOptions{Timeout: timeout}
		if opts.Dialer != nil {
			httpOpts.DialContext = opts.Dialer.DialContext
		}
		client = vantage.NewHTTPClient(httpOpts)
	}
	response, err := client.Do(request)
	if err != nil {
		result.Evidence.Error = boundedError(err)
		if connectionRefused(err) {
			result.State = observation.ServiceNotResponding
			result.Evidence.ResponseClass = responseTCPRefused
		}
		return result
	}
	defer response.Body.Close()
	bodyLimit := opts.MaxBodyBytes
	if bodyLimit <= 0 {
		bodyLimit = 64 * 1024
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, bodyLimit))
	result.State = observation.ServiceResponding
	result.Evidence.ResponseClass = "http_response"
	result.Evidence.HTTPStatus = response.StatusCode
	result.Evidence.HSTS = printable(response.Header.Get("Strict-Transport-Security"), 256)
	result.Evidence.Location = printable(response.Header.Get("Location"), 2048)
	result.Evidence.Server = printable(response.Header.Get("Server"), 128)
	result.Evidence.PoweredBy = printable(response.Header.Get("X-Powered-By"), 128)
	if response.TLS != nil {
		state := response.TLS
		result.Evidence.Address = response.Request.URL.Host
		result.Evidence.TLSVersion = tls.VersionName(state.Version)
		result.Evidence.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
		result.Evidence.SNI = state.ServerName
		populateTLSCryptoEvidence(&result.Evidence, *state)
		if len(state.PeerCertificates) > 0 {
			certificate := state.PeerCertificates[0]
			result.Evidence.CertificateSubject = certificate.Subject.String()
			result.Evidence.CertificateIssuer = certificate.Issuer.String()
			result.Evidence.CertificateExpiry = certificate.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	return result
}

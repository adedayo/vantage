package discovery

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	vantage "github.com/adedayo/vantage/pkg"
	"github.com/adedayo/vantage/pkg/ct"
)

const maxResponseBytes = 8 << 20

// boundedHTTP applies the same response bound to reused CT implementations.
type boundedHTTP struct{ client vantage.Doer }

func (b boundedHTTP) Do(req *http.Request) (*http.Response, error) {
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading discovery response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("discovery response exceeds %d bytes; results incomplete", maxResponseBytes)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

type certificateSource struct{ source ct.Source }

func (c certificateSource) Name() string { return c.source.Name() }

func (c certificateSource) Search(ctx context.Context, domain string) ([]string, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	certs, err := c.source.Search(ctx, domain)
	result := ct.Collect(domain, certs)
	return result.Hosts, nil, err
}

type hostSearch struct{ http vantage.Doer }

func (hostSearch) Name() string { return "hackertarget" }

func (h hostSearch) Search(ctx context.Context, domain string) ([]string, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.hackertarget.com/hostsearch/?q="+url.QueryEscape(domain), nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "vantage")
	resp, err := h.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HackerTarget returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	text := strings.TrimSpace(string(data))
	if strings.EqualFold(text, "no records found") {
		return nil, nil, nil
	}
	var hosts []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, address, ok := strings.Cut(strings.TrimSpace(line), ",")
		if !ok || net.ParseIP(strings.TrimSpace(address)) == nil {
			return hosts, nil, fmt.Errorf("HackerTarget returned an invalid host-search response (possible quota or service error)")
		}
		hosts = append(hosts, name)
	}
	var warnings []string
	if len(hosts) >= 50 {
		warnings = append(warnings, "HackerTarget free host-search result ceiling may have been reached; no pagination is available.")
	}
	return hosts, warnings, nil
}

// DefaultSources unions two CT services and an independent passive host source.
// Every request uses the consumer's HTTP egress, including pagination.
func DefaultSources(client vantage.Doer) []Source {
	httpClient := boundedHTTP{vantage.HTTPOr(client, vantage.HTTPOptions{Timeout: 30 * time.Second})}
	return []Source{
		certificateSource{ct.CertSpotterHistoryWith(httpClient)},
		certificateSource{ct.CrtShHistoryWith(httpClient)},
		hostSearch{http: httpClient},
	}
}

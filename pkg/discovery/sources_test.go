package discovery

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }
func response(body string, status int) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestDefaultSourcesUseInjectedHTTPAndHistoricalQueries(t *testing.T) {
	var requests []string
	client := doerFunc(func(r *http.Request) (*http.Response, error) {
		requests = append(requests, r.URL.Host)
		switch r.URL.Host {
		case "api.certspotter.com":
			if r.URL.Query().Get("after") == "" {
				return response(`[{"id":"1","dns_names":["a.example.com"]}]`, 200), nil
			}
			assert.Equal(t, "1", r.URL.Query().Get("after"))
			return response(`[]`, 200), nil
		case "crt.sh":
			assert.Empty(t, r.URL.Query().Get("excluded"), "expired certificates must remain discoverable")
			return response(`[{"name_value":"research2.example.com","not_after":"2020-01-01T00:00:00"}]`, 200), nil
		case "api.hackertarget.com":
			assert.Equal(t, "example.com", r.URL.Query().Get("q"))
			return response("b.example.com,192.0.2.2\n", 200), nil
		}
		return nil, fmt.Errorf("unexpected egress: %s", r.URL.Host)
	})
	result, err := Run(context.Background(), "example.com", nil, DefaultSources(client), answer(nil, nil), Options{})
	require.NoError(t, err)
	assert.Len(t, result.Hosts, 3)
	assert.Equal(t, []string{"api.certspotter.com", "api.certspotter.com", "crt.sh", "api.hackertarget.com"}, requests)
	assert.False(t, result.Partial)
}

func TestHostSearchReportsLimitsQuotaAndMalformedResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		wantError  bool
	}{
		{"rate limit", "", 429, true},
		{"quota in body", "API count exceeded", 200, true},
		{"empty", "no records found", 200, false},
		{"malformed", "a.example.com,not-an-ip", 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := hostSearch{http: boundedHTTP{doerFunc(func(*http.Request) (*http.Response, error) {
				return response(tc.body, tc.status), nil
			})}}
			_, _, err := source.Search(context.Background(), "example.com")
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
	var body strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&body, "host%d.example.com,192.0.2.1\n", i)
	}
	source := hostSearch{http: doerFunc(func(*http.Request) (*http.Response, error) { return response(body.String(), 200), nil })}
	names, warnings, err := source.Search(context.Background(), "example.com")
	require.NoError(t, err)
	assert.Len(t, names, 50)
	assert.NotEmpty(t, warnings)
}

func TestSourceResponseBodyIsBounded(t *testing.T) {
	sources := DefaultSources(doerFunc(func(*http.Request) (*http.Response, error) {
		return response(strings.Repeat("x", maxResponseBytes+1), 200), nil
	}))
	for _, source := range sources {
		_, _, err := source.Search(context.Background(), "example.com")
		require.ErrorContains(t, err, "exceeds")
	}
}

func TestCertSpotterPaginationBoundPreservesNames(t *testing.T) {
	page := 0
	source := DefaultSources(doerFunc(func(*http.Request) (*http.Response, error) {
		page++
		return response(fmt.Sprintf(`[{"id":"%d","dns_names":["page%d.example.com"]}]`, page, page), 200), nil
	}))[0]
	names, _, err := source.Search(context.Background(), "example.com")
	require.ErrorContains(t, err, "ten-page limit")
	assert.Len(t, names, 10)
	assert.Equal(t, 10, page)
}

func TestCertSpotterPaginationContinuesPastNamelessIssuances(t *testing.T) {
	page := 0
	source := DefaultSources(doerFunc(func(*http.Request) (*http.Response, error) {
		page++
		switch page {
		case 1:
			return response(`[{"id":"1","dns_names":[]}]`, 200), nil
		case 2:
			return response(`[{"id":"2","dns_names":["a.example.com"]}]`, 200), nil
		default:
			return response(`[]`, 200), nil
		}
	}))[0]
	names, _, err := source.Search(context.Background(), "example.com")
	require.NoError(t, err)
	assert.Equal(t, []string{"a.example.com"}, names)
	assert.Equal(t, 3, page)
}

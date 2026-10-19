package discovery

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeSource struct {
	name  string
	names []string
	err   error
}

func (s fakeSource) Name() string { return s.name }
func (s fakeSource) Search(context.Context, string) ([]string, []string, error) {
	return s.names, nil, s.err
}

func answer(positive map[string]bool, calls *[]string) Exchange {
	return func(_ context.Context, name string, typ uint16) (*dns.Msg, string, error) {
		if calls != nil {
			*calls = append(*calls, name)
		}
		msg := &dns.Msg{}
		if positive[name] && typ == dns.TypeA {
			msg.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name + ".", Rrtype: dns.TypeA}, A: net.ParseIP("192.0.2.1")}}
		}
		return msg, "fake", nil
	}
}

func TestDiscoveryUnionsSourcesAndKeepsPartialResults(t *testing.T) {
	exchange := answer(map[string]bool{"research2.example.com": true}, nil)
	result, err := Run(context.Background(), "example.com", nil, []Source{
		fakeSource{"one", []string{"RESEARCH2.Example.com.", "*.example.com", "evil-example.com", "a.example.com.evil.test", "192.0.2.1", "https://example.com"}, nil},
		fakeSource{"two", []string{"research2.example.com"}, errors.New("HTTP 429")},
	}, exchange, Options{})
	require.NoError(t, err)
	require.Len(t, result.Hosts, 1)
	assert.Equal(t, "research2.example.com", result.Hosts[0].Name)
	assert.Equal(t, []string{"one", "two"}, result.Hosts[0].Sources)
	assert.Equal(t, "resolves", result.Hosts[0].Status)
	assert.True(t, result.Partial)
	assert.Equal(t, "check_failed", result.Sources[1].State)
	assert.Contains(t, result.Sources[1].Error, "429")
}

func TestDiscoveryActiveGenerationAndBudgets(t *testing.T) {
	result, err := Run(context.Background(), "example.com", nil, nil,
		answer(map[string]bool{"research2.example.com": true}, nil), Options{Active: true})
	require.NoError(t, err)
	assert.Equal(t, DefaultBudget, result.Generated)
	assert.True(t, result.ActiveLimited)
	found := false
	for _, h := range result.Hosts {
		if h.Name == "research2.example.com" {
			found = true
			assert.Equal(t, "resolves", h.Status)
			assert.Equal(t, []string{"generated"}, h.Sources)
		}
	}
	assert.True(t, found, "generic vocabulary should reach research2 without an explicit host")

	result, err = Run(context.Background(), "example.com", []string{"z.example.com"}, nil,
		answer(nil, nil), Options{Active: true, Budget: 7, MaxHosts: 3})
	require.NoError(t, err)
	assert.Equal(t, 7, result.Generated)
	assert.Equal(t, 8, result.Candidates)
	assert.Equal(t, 5, result.Omitted)
	require.Len(t, result.Hosts, 3)
	assert.Equal(t, "z.example.com", result.Hosts[0].Name)
}

func TestDiscoveryPassiveDoesNotGuessAndWildcardSuppressesActive(t *testing.T) {
	var calls []string
	result, err := Run(context.Background(), "example.com", nil, nil, answer(nil, &calls), Options{})
	require.NoError(t, err)
	assert.Empty(t, calls)
	assert.Zero(t, result.Generated)

	for _, unknown := range []bool{false, true} {
		exchange := func(ctx context.Context, name string, typ uint16) (*dns.Msg, string, error) {
			if unknown {
				return nil, "", errors.New("DNS unavailable")
			}
			return answer(map[string]bool{name: true}, nil)(ctx, name, typ)
		}
		result, err = Run(context.Background(), "example.com", nil, nil, exchange, Options{Active: true})
		require.NoError(t, err)
		assert.True(t, result.ActiveSuppressed)
		assert.True(t, result.Partial)
		assert.Zero(t, result.Generated)
	}
}

func TestDiscoveryHistoryRevalidatesAndRetainsRetiredNames(t *testing.T) {
	dir := t.TempDir()
	result, err := Run(context.Background(), "example.com", nil,
		[]Source{fakeSource{"passive", []string{"a.example.com"}, nil}},
		answer(map[string]bool{"a.example.com": true}, nil), Options{HistoryDir: dir})
	require.NoError(t, err)
	assert.False(t, result.Partial)
	result, err = Run(context.Background(), "example.com", nil, nil, answer(nil, nil), Options{HistoryDir: dir})
	require.NoError(t, err)
	require.Len(t, result.Hosts, 1)
	assert.Equal(t, "absent", result.Hosts[0].Status)
	assert.Contains(t, result.Hosts[0].Sources, "history")
	history, err := loadHistory(dir, "example.com")
	require.NoError(t, err)
	require.Len(t, history, 1)
	path, err := historyPath(dir, "example.com")
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestDiscoveryReportsCorruptHistoryWithoutOverwriting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "example.com.json")
	require.NoError(t, os.WriteFile(path, []byte("{broken"), 0o600))
	result, err := Run(context.Background(), "example.com", nil, nil, answer(nil, nil), Options{HistoryDir: dir})
	require.NoError(t, err)
	assert.True(t, result.Partial)
	assert.Contains(t, strings.Join(result.Warnings, " "), "invalid history")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "{broken", string(data))
}

func TestDiscoveryCancellationAndDNSFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Run(ctx, "example.com", []string{"a.example.com"}, nil, answer(nil, nil), Options{})
	require.ErrorIs(t, err, context.Canceled)
	result, err := Run(context.Background(), "example.com", []string{"a.example.com"}, nil,
		func(context.Context, string, uint16) (*dns.Msg, string, error) {
			return nil, "", errors.New("SERVFAIL")
		}, Options{})
	require.NoError(t, err)
	assert.True(t, result.Partial)
	assert.Equal(t, "unknown", result.Hosts[0].Status)
	assert.Contains(t, result.Hosts[0].Error, "SERVFAIL")
}

func TestNormaliseRejectsInvalidNames(t *testing.T) {
	for _, name := range []string{"*.example.com", "x_example.com", "-a.example.com", "a-.example.com",
		"example.com.evil.test", "evil-example.com", strings.Repeat("a", 64) + ".example.com", "https://a.example.com"} {
		assert.Empty(t, Normalise("example.com", name), name)
	}
	assert.Equal(t, "a.example.com", Normalise("example.com", " A.EXAMPLE.COM. "))
}

func TestDiscoveryDoesNotTrustRecordsOwnedByAnotherName(t *testing.T) {
	result, err := Run(context.Background(), "example.com", []string{"a.example.com"}, nil,
		func(context.Context, string, uint16) (*dns.Msg, string, error) {
			return &dns.Msg{Answer: []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: "different.example.com.", Rrtype: dns.TypeA},
				A:   net.ParseIP("192.0.2.1"),
			}}}, "", nil
		}, Options{})
	require.NoError(t, err)
	assert.Equal(t, "absent", result.Hosts[0].Status)
}

func TestDiscoveryHistoryReportsInvalidAndUnwritableLocations(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "not-a-directory")
	require.NoError(t, os.WriteFile(blocked, []byte("occupied"), 0o600))
	result, err := Run(context.Background(), "example.com", []string{"a.example.com"}, nil,
		answer(map[string]bool{"a.example.com": true}, nil), Options{HistoryDir: blocked})
	require.NoError(t, err)
	assert.True(t, result.Partial)
	assert.Contains(t, strings.Join(result.Warnings, " "), "history:")

	path := filepath.Join(dir, "example.com.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"version":1,"domain":"example.com","hosts":[{"name":"outside.test"}]}`), 0o600))
	result, err = Run(context.Background(), "example.com", nil, nil, answer(nil, nil), Options{HistoryDir: dir})
	require.NoError(t, err)
	assert.True(t, result.Partial)
	assert.Empty(t, result.Hosts)
	assert.Contains(t, strings.Join(result.Warnings, " "), "out-of-scope")
}

func TestHistoryConcurrentUpdatesMerge(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, name := range []string{"a.example.com", "b.example.com"} {
		wg.Go(func() {
			errs <- saveHistory(dir, "example.com", []Host{{
				Name: name, Status: "resolves", Sources: []string{"test"},
			}})
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	hosts, err := loadHistory(dir, "example.com")
	require.NoError(t, err)
	require.Len(t, hosts, 2)
	assert.Equal(t, "a.example.com", hosts[0].Name)
	assert.Equal(t, "b.example.com", hosts[1].Name)
}

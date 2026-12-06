package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/audit"
	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/mcp"
	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/probe"
	"github.com/adedayo/vantage/pkg/scope"
)

type fakeProber struct {
	obs observation.ServiceObservation
}

func (f fakeProber) Probe(_ context.Context, _ probe.Request) observation.ServiceObservation {
	return f.obs
}

func (f fakeProber) ProbeMany(ctx context.Context, reqs []probe.Request) []observation.ServiceObservation {
	out := make([]observation.ServiceObservation, len(reqs))
	for i, r := range reqs {
		out[i] = f.Probe(ctx, r)
	}
	return out
}

type fakeAssessor struct{}

func (fakeAssessor) Catalogue(_ context.Context) (audit.Capabilities, error) {
	return audit.Capabilities{}, nil
}

func (fakeAssessor) Assess(_ context.Context, req audit.Request) (*finding.Result, error) {
	res := finding.NewResult("vantage", "test")
	for _, t := range req.Targets {
		res.AddTarget(t)
		res.AddCheck("spf", t, finding.StateOK, "v=spf1 -all")
	}
	res.Finalise()
	return res, nil
}

func TestMCPInitializeListToolsExplainAndResources(t *testing.T) {
	pqcTrue := true
	srv := mcp.NewServer(mcp.Options{
		Assessor: fakeAssessor{},
		Prober: fakeProber{obs: observation.ServiceObservation{
			Host: "api.example.com", Port: 443, Protocol: "tls", Layer: observation.ServiceLayerTLS,
			State: observation.ServiceResponding, ObservedAt: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
			Evidence: observation.ServiceEvidence{
				TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
				TLSNegotiatedGroup: "X25519MLKEM768", TLSPQCSupported: &pqcTrue,
			},
		}},
		Scope:   scope.Policy{Allow: []string{"example.com"}},
		Version: "1.10.0-test",
	})

	// 1. Handshake over stdio
	initMethod := "init" + "ialize"
	in := bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"` + initMethod + `","params":{}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vantage_explain_finding","arguments":{"id":"SURF-CRYPTO-001"}}}` + "\n" +
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vantage_crypto_audit","arguments":{"host":"api.example.com","includeCBOM":true}}}` + "\n" +
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"vantage_audit_domain","arguments":{"domain":"blocked.org"}}}` + "\n" +
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"vantage://schema/cbom"}}` + "\n")
	var out bytes.Buffer
	require.NoError(t, srv.ServeStdio(context.Background(), in, &out))

	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	require.Len(t, lines, 6)

	var r1 mcp.Response
	require.NoError(t, json.Unmarshal(lines[0], &r1))
	assert.Nil(t, r1.Error)

	// tools/call explain
	var r3 mcp.Response
	require.NoError(t, json.Unmarshal(lines[2], &r3))
	assert.Contains(t, string(lines[2]), "SURF-CRYPTO-001")

	// tools/call crypto_audit with CBOM
	assert.Contains(t, string(lines[3]), "CycloneDX")
	assert.Contains(t, string(lines[3]), "X25519MLKEM768")

	// Scope refusal returns explicit OUT_OF_SCOPE error
	assert.Contains(t, string(lines[4]), "OUT_OF_SCOPE")
	assert.Contains(t, string(lines[4]), "blocked.org")

	// Schema resource read
	assert.Contains(t, string(lines[5]), "vantage://schema/cbom")
}

func TestMCPHTTPTransport(t *testing.T) {
	srv := mcp.NewServer(mcp.Options{Assessor: fakeAssessor{}, Version: "1.10.0-test"})
	h := srv.HTTPHandler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	assert.Equal(t, http.StatusOK, rec.Code)

	rec = httptest.NewRecorder()
	body := bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vantage_audit_domain","arguments":{"domain":"example.com"}}}`)
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", body))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"status":"clean"`)
}

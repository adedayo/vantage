package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/finding"
)

func TestTakeoverHostsUsesStrongHostEvidenceNotParentTarget(t *testing.T) {
	r := finding.NewResult("vantage", "test")
	alias := finding.New("SURF-TKO-002", "example.com",
		finding.DNSEvidence("Z.Example.com.", "CNAME", "unclaimed.provider.test", ""))
	dangle := finding.New("SURF-DANGLE-001", "example.com",
		finding.ComputedEvidence("dangle.host", "a.example.com"))
	r.Add(alias, dangle, dangle,
		alias.WithConfidence(finding.ConfidenceLow),
		finding.New("SURF-TKO-001", "example.com",
			finding.DNSEvidence("b.example.com", "CNAME", "absent.provider.test", "")).
			WithConfidence(finding.ConfidenceHigh),
		finding.New("SURF-TKO-004", "example.com",
			finding.DNSEvidence("weak.example.com", "CNAME", "absent.test", "")),
		finding.New("SURF-TKO-005", "example.com",
			finding.ComputedEvidence("takeover.nameserver", "ns.other.test")),
		finding.New("SURF-DANGLE-002", "example.com",
			finding.ComputedEvidence("dangle.host", "weaker.example.com")),
		finding.New("SURF-DANGLE-004", "example.com",
			finding.ComputedEvidence("dangle.host", "lb.example.com")),
		finding.New("SURF-DANGLE-001", "example.com"),
		finding.New("SURF-DANGLE-001", "example.com",
			finding.ComputedEvidence("dangle.host", "outside.test")),
		finding.New("SURF-DANGLE-001", "example.com",
			finding.ComputedEvidence("dangle.host", "bad.example.com\ninjected.example.com")),
	)
	suppressed := finding.New("SURF-DANGLE-001", "example.com",
		finding.ComputedEvidence("dangle.host", "suppressed.example.com"))
	suppressed.Suppressed = true
	r.Add(suppressed)
	assert.Equal(t, []string{"a.example.com", "b.example.com", "z.example.com"},
		takeoverHosts(r, finding.SeverityInfo))
	assert.Equal(t, []string{"b.example.com", "z.example.com"},
		takeoverHosts(r, finding.SeverityCritical))
}

func TestTakeoverHostsExcludesWildcardDemotedFindings(t *testing.T) {
	r := finding.NewResult("vantage", "test")
	r.Add(finding.New("SURF-TKO-002", "example.com",
		finding.DNSEvidence("wild.example.com", "CNAME", "target.test", "")).
		WithConfidence(finding.ConfidenceLow))
	assert.Empty(t, takeoverHosts(r, finding.SeverityInfo))
}

func TestEmitTakeoverHostsPreservesWarningsAndExitCodes(t *testing.T) {
	oldMin, oldFail := minSeverity, failOnSeverity
	t.Cleanup(func() { minSeverity, failOnSeverity = oldMin, oldFail })
	minSeverity, failOnSeverity = "info", ""
	r := finding.NewResult("vantage", "test")
	r.Add(finding.New("SURF-DANGLE-001", "example.com",
		finding.ComputedEvidence("dangle.host", "research2.example.com")))
	r.AddCheck("dangle", "example.com", finding.StateOK, "warning: probe budget reached")
	r.AddError(finding.CheckError{Check: "discovery", Target: "example.com",
		Code: finding.ErrCodeDiscoveryIncomplete, Message: "partial discovery"})
	var stdout, stderr bytes.Buffer
	err := emitTakeoverHosts(&stdout, &stderr, r)
	var exit *silentExit
	require.ErrorAs(t, err, &exit)
	assert.Equal(t, ExitPartial, exit.code)
	assert.Equal(t, "research2.example.com\n", stdout.String())
	assert.Contains(t, stderr.String(), "claimability is not proven")
	assert.Contains(t, stderr.String(), "probe budget reached")
	assert.Contains(t, stderr.String(), "partial discovery")
	assert.Contains(t, stderr.String(), "Results: 1 hostname(s)")
	assert.Less(t, strings.Index(stderr.String(), "Results:"), strings.Index(stderr.String(), "Coverage and warnings"))
	failOnSeverity = "high"
	err = emitTakeoverHosts(&stdout, &stderr, r)
	require.ErrorAs(t, err, &exit)
	assert.Equal(t, ExitFindings, exit.code)
}

type failingHostWriter struct{}

func (failingHostWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestEmitTakeoverHostsEmptyAndWriteFailures(t *testing.T) {
	oldMin, oldFail := minSeverity, failOnSeverity
	t.Cleanup(func() { minSeverity, failOnSeverity = oldMin, oldFail })
	minSeverity, failOnSeverity = "info", ""
	r := finding.NewResult("vantage", "test")
	var stdout, stderr bytes.Buffer
	require.NoError(t, emitTakeoverHosts(&stdout, &stderr, r))
	assert.Empty(t, stdout.String())
	assert.Contains(t, stderr.String(), "empty list is not proof of safety")
	err := emitTakeoverHosts(&stdout, failingHostWriter{}, r)
	require.Error(t, err)
	assert.Equal(t, ExitError, exitCodeOf(err))
	r.Add(finding.New("SURF-DANGLE-001", "example.com",
		finding.ComputedEvidence("dangle.host", "a.example.com")))
	err = emitTakeoverHosts(failingHostWriter{}, &stderr, r)
	require.Error(t, err)
	assert.Equal(t, ExitError, exitCodeOf(err))
}

func TestTakeoverHostOutputRejectsConflictingFlags(t *testing.T) {
	old := auditTakeoverHosts
	t.Cleanup(func() { auditTakeoverHosts = old })
	auditTakeoverHosts = true
	for _, name := range []string{"format", "summary", "fields", "no-catalogue-text", "findings"} {
		cmd := &cobra.Command{}
		cmd.Flags().String(name, "", "")
		require.NoError(t, cmd.Flags().Set(name, "value"))
		require.ErrorContains(t, validateTakeoverHostOutput(cmd), "--"+name)
	}
	require.NoError(t, validateTakeoverHostOutput(&cobra.Command{}))
}

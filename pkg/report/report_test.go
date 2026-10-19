package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/observation"
)

// sample builds a representative result: several severities, evidence, a check
// state and a failed check.
func sample() *finding.Result {
	r := finding.NewResult("vantage", "v1.0.0-test")
	r.AddTarget("example.com")
	r.Add(
		finding.New("SURF-SPF-004", "example.com",
			finding.DNSEvidence("example.com", "TXT", "v=spf1 +all", "1.1.1.1:53")),
		finding.New("SURF-DMARC-002", "example.com",
			finding.DNSEvidence("_dmarc.example.com", "TXT", "v=DMARC1; p=none", "1.1.1.1:53")),
	)
	r.AddCheck("spf", "example.com", finding.StateOK, "v=spf1 +all")
	r.AddCheck("dmarc", "example.com", finding.StateOK, "v=DMARC1; p=none")
	r.AddCheck("dkim", "example.com", finding.StateNotChecked)
	r.AddError(finding.CheckError{
		Check: "mtasts", Target: "example.com", Code: finding.ErrCodeTimeout,
		Message: "error: timed out", Retryable: true, RetryAfterSeconds: 5,
	})
	r.Finalise()
	return r
}

func render(t *testing.T, opts Options) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, Render(&buf, sample(), opts))
	return buf.String()
}

func TestParseFormat(t *testing.T) {
	for _, name := range Formats() {
		got, err := ParseFormat(name)
		require.NoError(t, err)
		assert.Equal(t, Format(name), got)
	}

	got, err := ParseFormat("  JSON  ")
	require.NoError(t, err)
	assert.Equal(t, FormatJSON, got)

	_, err = ParseFormat("xml")
	assert.Error(t, err)
}

func TestFormatStructured(t *testing.T) {
	assert.False(t, FormatText.Structured())
	assert.True(t, FormatJSON.Structured())
	assert.True(t, FormatSARIF.Structured())
}

func TestRenderTextIncludesEvidenceAndRemediation(t *testing.T) {
	out := render(t, Options{Format: FormatText})

	assert.Contains(t, out, "CRITICAL")
	assert.Contains(t, out, "SURF-SPF-004")
	assert.Contains(t, out, "v=spf1 +all", "text output must show the evidence")
	assert.Contains(t, out, "Fix:", "text output must show the remediation")
	assert.Contains(t, out, "Posture:")
	assert.Contains(t, out, "Checks that could not complete:")
}

func TestTakeoverTextNamesRiskAndAffectedHostBeforeEvidence(t *testing.T) {
	for _, tc := range []struct {
		id, risk string
	}{
		{"SURF-TKO-001", "Subdomain takeover exposure"},
		{"SURF-TKO-002", "Subdomain takeover exposure"},
		{"SURF-TKO-003", "Possible subdomain takeover"},
		{"SURF-TKO-004", "Broken DNS alias"},
		{"SURF-TKO-005", "Potential DNS takeover"},
		{"SURF-DANGLE-001", "Suspected dangling DNS"},
		{"SURF-DANGLE-002", "Possible dangling DNS"},
		{"SURF-DANGLE-004", "Informational DNS reliability concern"},
		{"SURF-DANGLE-005", "Informational availability concern"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			r := finding.NewResult("vantage", "test")
			r.AddTarget("example.com")
			evidence := finding.ComputedEvidence("dangle.host", "research2.example.com")
			if strings.HasPrefix(tc.id, "SURF-TKO-") {
				evidence = finding.DNSEvidence("research2.example.com", "CNAME", "target.test", "")
				if tc.id == "SURF-TKO-005" {
					evidence = finding.ComputedEvidence("takeover.nameserver", "ns.example.com")
				}
			}
			r.Add(finding.New(tc.id, "example.com", evidence))
			r.Finalise()
			for _, quiet := range []bool{false, true} {
				var buf bytes.Buffer
				require.NoError(t, Render(&buf, r, Options{Format: FormatText, Quiet: quiet}))
				out := buf.String()
				assert.Contains(t, out, "Risk: "+tc.risk)
				if evidence.Kind == "dns-record" {
					assert.Contains(t, out, "Affected hostname: "+evidence.Name)
				} else {
					assert.Contains(t, out, "Affected hostname: "+evidence.Value)
				}
				assert.Less(t, strings.Index(out, "Risk:"), strings.Index(out, "Evidence:"))
			}
		})
	}
}

func TestDiscoveryCoverageSurvivesSummaryAndJSON(t *testing.T) {
	r := finding.NewResult("vantage", "test")
	r.AddTarget("example.com")
	r.Summary.GradeScope = "Assessed findings only; discovery is best effort."
	r.Checks = []finding.CheckResult{{
		Check: "discovery", Target: "example.com", State: finding.StateCheckFailed,
		Records: []string{"The grade describes assessed findings, not inventory completeness.",
			"warning: passive source unavailable"},
		Observation: &finding.Observation{Discovery: &observation.Discovery{
			Domain: "example.com", Partial: true, Omitted: 7,
		}},
	}}
	r.Finalise()
	for _, summary := range []bool{false, true} {
		var buf bytes.Buffer
		require.NoError(t, Render(&buf, r, Options{Format: FormatText, Summary: summary}))
		assert.Contains(t, buf.String(), "not inventory completeness")
		assert.Contains(t, buf.String(), "passive source unavailable")
	}
	var buf bytes.Buffer
	require.NoError(t, Render(&buf, r, Options{Format: FormatJSON}))
	var decoded finding.Result
	require.NoError(t, json.Unmarshal(buf.Bytes(), &decoded))
	assert.Equal(t, "1.3", decoded.SchemaVersion)
	assert.Contains(t, decoded.Summary.GradeScope, "best effort")
	require.Len(t, decoded.Checks, 1)
	assert.Equal(t, 7, decoded.Checks[0].Observation.Discovery.Omitted)
	for _, format := range []Format{FormatJSON, FormatNDJSON} {
		buf.Reset()
		require.NoError(t, Render(&buf, r, Options{Format: format, Summary: true}))
		assert.Contains(t, buf.String(), "grade_scope")
		assert.Contains(t, buf.String(), "best effort")
	}
}

// TestRenderTextOrdersMostSevereFirst matters for usability: the reader's
// attention is finite and should land on the worst problem.
func TestRenderTextOrdersMostSevereFirst(t *testing.T) {
	out := render(t, Options{Format: FormatText})
	assert.Less(t, strings.Index(out, "SURF-SPF-004"), strings.Index(out, "SURF-DMARC-002"))
}

func TestTextSeparatesResultsFromGroupedCoverage(t *testing.T) {
	r := sample()
	r.Checks = append(r.Checks, finding.CheckResult{
		Check: "discovery", Target: "example.com", State: finding.StateCheckFailed,
		Records: []string{"warning: crt.sh: error: HTTP 502", "warning: result ceiling reached"},
		Observation: &finding.Observation{Discovery: &observation.Discovery{
			Candidates: 3, Generated: 2, ActiveLimited: true,
			Sources: []observation.DiscoverySource{{
				Name: "crt.sh", State: "check_failed", Error: "error: HTTP 502",
			}},
		}},
	})
	var buf bytes.Buffer
	require.NoError(t, Render(&buf, r, Options{Format: FormatText}))
	out := buf.String()
	assert.Less(t, strings.Index(out, "Results\n"), strings.Index(out, "SURF-SPF-004"))
	assert.Less(t, strings.Index(out, "SURF-SPF-004"), strings.Index(out, "Coverage and warnings"))
	assert.Less(t, strings.Index(out, "Coverage and warnings"), strings.Index(out, "HTTP 502"))
	assert.Equal(t, 1, strings.Count(out, "HTTP 502"))
	assert.Contains(t, out, "example.com / discovery [check_failed]")
	assert.Contains(t, out, "result ceiling reached")
	assert.Contains(t, out, "candidate budget")
}

func TestRenderTextHasNoColourByDefault(t *testing.T) {
	out := render(t, Options{Format: FormatText})
	assert.NotContains(t, out, "\033[", "colour must be opt-in")
}

// A check can succeed and still have been unable to do its whole job. Text is
// the default format, so a degradation visible only in JSON is one most
// readers never see: "no findings (grade A)" printed over a check that lost
// half its provider coverage is the most misleading thing this tool could say.
func TestRenderTextSurfacesWarningRecords(t *testing.T) {
	r := finding.NewResult("vantage", "v1.0.0-test")
	r.AddTarget("example.com")
	r.AddCheck("net", "example.com", finding.StateOK,
		"warning: provider ranges unavailable, attribution incomplete: Amazon Web Services",
		"example.com 52.1.2.3 (not attributed — coverage incomplete)")
	r.Finalise()

	var buf bytes.Buffer
	require.NoError(t, Render(&buf, r, Options{Format: FormatText}))
	out := buf.String()

	assert.Contains(t, out, "Warning:")
	assert.Contains(t, out, "attribution incomplete")
	// The "warning:" prefix is a marker for the renderer, not something to
	// print back at the reader.
	assert.NotContains(t, out, "warning: provider")
}

// Ordinary records are data, not warnings, and must not be promoted.
func TestRenderTextDoesNotTreatOrdinaryRecordsAsWarnings(t *testing.T) {
	r := finding.NewResult("vantage", "v1.0.0-test")
	r.AddTarget("example.com")
	r.AddCheck("net", "example.com", finding.StateOK, "example.com 52.1.2.3 (Amazon Web Services)")
	r.Finalise()

	var buf bytes.Buffer
	require.NoError(t, Render(&buf, r, Options{Format: FormatText}))
	assert.NotContains(t, buf.String(), "Warning:")
}

func TestRenderJSONIsValidAndComplete(t *testing.T) {
	out := render(t, Options{Format: FormatJSON})

	var result finding.Result
	require.NoError(t, json.Unmarshal([]byte(out), &result),
		"JSON output must be parseable")

	assert.Equal(t, finding.SchemaVersion, result.SchemaVersion)
	assert.Equal(t, "vantage", result.Tool.Name)
	assert.Equal(t, []string{"example.com"}, result.Targets)
	assert.Len(t, result.Findings, 2)
	assert.Equal(t, 1, result.Summary.Critical)
	assert.Len(t, result.Errors, 1)
	assert.True(t, result.Errors[0].Retryable,
		"the retry hint must survive serialisation")
}

// TestRenderJSONRoundTrips guards the contract that a consumer can read our
// output back into the same structure.
func TestRenderJSONRoundTrips(t *testing.T) {
	out := render(t, Options{Format: FormatJSON})

	var result finding.Result
	require.NoError(t, json.Unmarshal([]byte(out), &result))
	assert.Equal(t, finding.SeverityCritical, result.Findings[0].Severity,
		"severity must round trip as a name, not an integer")
}

func TestRenderNDJSONEmitsOneObjectPerLine(t *testing.T) {
	out := render(t, Options{Format: FormatNDJSON})

	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.GreaterOrEqual(t, len(lines), 4)

	kinds := make([]string, 0, len(lines))
	for _, line := range lines {
		var obj map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &obj),
			"every NDJSON line must be a standalone JSON object")
		kind, ok := obj["kind"].(string)
		require.True(t, ok, "every NDJSON record must be tagged with a kind")
		kinds = append(kinds, kind)
	}

	assert.Equal(t, "meta", kinds[0], "the metadata record must come first")
	assert.Contains(t, kinds, "finding")
	assert.Contains(t, kinds, "check")
	assert.Contains(t, kinds, "error")
}

func TestRenderCSVHasHeaderAndRows(t *testing.T) {
	out := render(t, Options{Format: FormatCSV})

	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 3, "one header row plus two findings")
	assert.Equal(t, csvHeader, rows[0])
	assert.Equal(t, "SURF-SPF-004", rows[1][1])
	assert.Equal(t, "critical", rows[1][2])
}

func TestRenderSARIFIsWellFormed(t *testing.T) {
	out := render(t, Options{Format: FormatSARIF})

	var log map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &log))
	assert.Equal(t, "2.1.0", log["version"])

	runs, ok := log["runs"].([]any)
	require.True(t, ok)
	require.Len(t, runs, 1)
	run, ok := runs[0].(map[string]any)
	require.True(t, ok)

	tool, ok := run["tool"].(map[string]any)
	require.True(t, ok)
	driver, ok := tool["driver"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "vantage", driver["name"])
	rules, ok := driver["rules"].([]any)
	require.True(t, ok)
	assert.Len(t, rules, 2)

	results, ok := run["results"].([]any)
	require.True(t, ok)
	require.Len(t, results, 2)
	first, ok := results[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "SURF-SPF-004", first["ruleId"])
	assert.Equal(t, "error", first["level"], "critical must map to the SARIF error level")
}

func TestMinSeverityFilters(t *testing.T) {
	out := render(t, Options{Format: FormatJSON, MinSeverity: finding.SeverityHigh})

	var result finding.Result
	require.NoError(t, json.Unmarshal([]byte(out), &result))
	assert.Len(t, result.Findings, 1)
	assert.Equal(t, "SURF-SPF-004", result.Findings[0].ID)
}

func TestSummaryOmitsDetail(t *testing.T) {
	out := render(t, Options{Format: FormatJSON, Summary: true})

	var envelope map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &envelope))

	assert.Contains(t, envelope, "summary")
	assert.Contains(t, envelope, "finding_ids")
	assert.NotContains(t, envelope, "findings",
		"--summary must omit the full findings array")
}

// TestNoCatalogueTextTrimsProse verifies the token-economy option removes only
// the prose, leaving the identifiers a consumer needs to resolve it later.
func TestNoCatalogueTextTrimsProse(t *testing.T) {
	out := render(t, Options{Format: FormatJSON, NoCatalogueText: true})

	var result finding.Result
	require.NoError(t, json.Unmarshal([]byte(out), &result))
	require.NotEmpty(t, result.Findings)

	assert.Empty(t, result.Findings[0].Description)
	assert.Empty(t, result.Findings[0].Remediation)
	assert.NotEmpty(t, result.Findings[0].ID, "the ID must survive so guidance stays resolvable")
	assert.NotEmpty(t, result.Findings[0].Title)
}

func TestFieldsProjection(t *testing.T) {
	out := render(t, Options{Format: FormatJSON, Fields: []string{"severity"}})

	var result finding.Result
	require.NoError(t, json.Unmarshal([]byte(out), &result))
	require.NotEmpty(t, result.Findings)

	f := result.Findings[0]
	assert.Equal(t, finding.SeverityCritical, f.Severity)
	assert.Empty(t, f.Title)
	// ID and target are never projected away: without them the finding is not
	// interpretable at all.
	assert.Equal(t, "SURF-SPF-004", f.ID)
	assert.Equal(t, "example.com", f.Target)
}

func TestRenderIsDeterministic(t *testing.T) {
	first := render(t, Options{Format: FormatJSON})
	second := render(t, Options{Format: FormatJSON})

	// Timestamps differ between constructions, so compare the findings only.
	var a, b finding.Result
	require.NoError(t, json.Unmarshal([]byte(first), &a))
	require.NoError(t, json.Unmarshal([]byte(second), &b))

	require.Len(t, a.Findings, len(b.Findings))
	for i := range a.Findings {
		assert.Equal(t, a.Findings[i].ID, b.Findings[i].ID)
	}
}

func TestRenderEmptyResult(t *testing.T) {
	var buf bytes.Buffer
	empty := finding.NewResult("vantage", "test")
	empty.AddTarget("clean.example")

	require.NoError(t, Render(&buf, empty, Options{Format: FormatText}))
	assert.Contains(t, buf.String(), "no findings")
}

func TestUnknownFormatIsRejected(t *testing.T) {
	var buf bytes.Buffer
	err := Render(&buf, sample(), Options{Format: Format("toml")})
	assert.Error(t, err)
}

func TestFieldNamesAreStable(t *testing.T) {
	assert.Equal(t, FieldNames(), FieldNames())
	assert.Contains(t, FieldNames(), "severity")
}

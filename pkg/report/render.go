package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/adedayo/vantage/pkg/finding"
)

// ANSI colour codes, applied only when the caller asks for colour (which the
// CLI does only for an interactive terminal).
const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiYellow = "\033[33m"
	ansiBlue   = "\033[34m"
	ansiCyan   = "\033[36m"
)

// Text layout. The total width is kept within 80 columns so that reports stay
// readable in a default terminal and in pasted incident tickets, rather than
// relying on the terminal to re-wrap them into a ragged mess.
const (
	textWidth    = 80
	detailIndent = "          " // aligns continuation lines under the title
)

func severityColour(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical, finding.SeverityHigh:
		return ansiRed
	case finding.SeverityMedium:
		return ansiYellow
	case finding.SeverityLow:
		return ansiBlue
	default:
		return ansiCyan
	}
}

// renderText writes the analyst-facing report: most severe first, with the
// evidence that justifies each finding and the action that resolves it.
func renderText(w io.Writer, result *finding.Result, opts Options) error {
	paint := func(colour, text string) string {
		if !opts.Colour {
			return text
		}
		return colour + text + ansiReset
	}

	for _, target := range result.Targets {
		fmt.Fprintf(w, "%s  \u2500\u2500 %s\n",
			paint(ansiBold, target), targetSummary(result, target).Describe())
	}
	if len(result.Targets) > 1 {
		// The overall line is separate because the grade applies to the run as
		// a whole; attaching it to each target would imply a per-target grade
		// that has not been calculated.
		fmt.Fprintf(w, "%s  \u2500\u2500 %s\n",
			paint(ansiBold, "overall"), result.Summary.Describe())
	}
	if len(result.Targets) == 0 {
		fmt.Fprintf(w, "%s\n", result.Summary.Describe())
	}
	if opts.Summary {
		if err := renderPosture(w, result, opts); err != nil {
			return err
		}
		return RenderCoverage(w, result)
	}

	fmt.Fprintln(w, "\nResults")
	fmt.Fprintln(w, "-------")
	if len(result.Findings) == 0 {
		fmt.Fprintln(w, "No findings on the assets assessed. See coverage below.")
	}
	for _, f := range result.Findings {
		label := strings.ToUpper(f.Severity.String())
		suffix := ""
		if f.Suppressed {
			suffix = paint(ansiDim, "  [suppressed: "+f.SuppressionReason+"]")
		}
		fmt.Fprintf(w, "%-9s %s  %s%s\n",
			paint(severityColour(f.Severity), label), paint(ansiBold, f.ID), f.Title, suffix)

		if len(result.Targets) > 1 {
			fmt.Fprintf(w, "          Target: %s\n", f.Target)
		}
		if risk := takeoverRisk(f.ID); risk != "" {
			fmt.Fprintf(w, "%sRisk: %s\n", detailIndent,
				wrap(risk, textWidth-len(detailIndent)-len("Risk: ")))
			hosts := map[string]bool{}
			for _, e := range f.Evidence {
				host := ""
				switch {
				case f.Check == "tko" && e.Kind == "dns-record" && e.Type == "CNAME":
					host = e.Name
				case e.Name == "dangle.host" || e.Name == "takeover.nameserver":
					host = e.Value
				}
				if host != "" && !hosts[host] {
					fmt.Fprintf(w, "%sAffected hostname: %s\n", detailIndent, host)
					hosts[host] = true
				}
			}
		}
		if f.Description != "" && !opts.Quiet {
			fmt.Fprintf(w, "%s%s\n", detailIndent, wrap(f.Description, textWidth-len(detailIndent)))
		}
		for _, e := range f.Evidence {
			fmt.Fprintf(w, "%s%s %s\n", detailIndent, paint(ansiDim, "Evidence:"), evidenceLine(e))
		}
		// Rendered after the evidence and labelled distinctly, because it
		// qualifies what the evidence supports rather than adding to it.
		if f.Basis != "" && !opts.Quiet {
			const basisLabel = "Basis: "
			fmt.Fprintf(w, "%s%s%s\n", detailIndent, paint(ansiDim, basisLabel),
				wrap(f.Basis, textWidth-len(detailIndent)-len(basisLabel)))
		}
		if f.Remediation != "" && !opts.Quiet {
			const fixLabel = "Fix: "
			fmt.Fprintf(w, "%s%s%s\n", detailIndent, paint(ansiDim, fixLabel),
				wrap(f.Remediation, textWidth-len(detailIndent)-len(fixLabel)))
		}
		if f.Confidence < finding.ConfidenceHigh {
			fmt.Fprintf(w, "          %s\n",
				paint(ansiDim, "Confidence: "+f.Confidence.String()+" \u2014 based on inference, verify before acting"))
		}
		fmt.Fprintln(w)
	}

	if err := renderPosture(w, result, opts); err != nil {
		return err
	}

	return RenderCoverage(w, result)
}

func takeoverRisk(id string) string {
	switch id {
	case "SURF-TKO-001", "SURF-TKO-002":
		return "Subdomain takeover exposure. An unclaimed third-party service could let another party serve content under your hostname. Claimability has not been proven."
	case "SURF-TKO-003":
		return "Possible subdomain takeover; unverified. Confirm that the third-party service is still controlled by your organisation."
	case "SURF-TKO-004":
		return "Broken DNS alias and potential subdomain takeover if its target becomes claimable. Current claimability is unknown."
	case "SURF-TKO-005":
		return "Potential DNS takeover. If the missing nameserver name can be registered, another party could control DNS answers for this zone. Registration availability has not been verified."
	case "SURF-DANGLE-001":
		return "Suspected dangling DNS / subdomain takeover exposure. This hostname points to infrastructure presenting an unrelated trusted identity. Visitors or traffic may reach another party. Reassignment and claimability are not proven."
	case "SURF-DANGLE-002":
		return "Possible dangling DNS / subdomain takeover exposure. The endpoint presents an unrelated identity or redirect, but the evidence is weaker. Ownership and claimability are unknown."
	case "SURF-DANGLE-004":
		return "Informational DNS reliability concern, not evidence of takeover. A fixed address may stop working when a load balancer rotates addresses."
	case "SURF-DANGLE-005":
		return "Informational availability concern, not evidence of takeover. HTTP and TLS refuse connections; check whether the service was retired."
	}
	return ""
}

// targetSummary counts the findings belonging to one target.
//
// With a single target this is the whole result, grade included. With several,
// each target gets its own counts but no grade: grading is a run-level policy
// decision and inventing a per-target one here would misrepresent it.
func targetSummary(result *finding.Result, target string) finding.Summary {
	if len(result.Targets) <= 1 {
		return result.Summary
	}
	var s finding.Summary
	for _, f := range result.Findings {
		if f.Target != target {
			continue
		}
		if f.Suppressed {
			s.Suppressed++
			continue
		}
		switch f.Severity {
		case finding.SeverityCritical:
			s.Critical++
		case finding.SeverityHigh:
			s.High++
		case finding.SeverityMedium:
			s.Medium++
		case finding.SeverityLow:
			s.Low++
		case finding.SeverityInfo:
			s.Info++
		}
		s.Total++
	}
	return s
}

// renderPosture prints the at-a-glance state of each check. It deliberately
// distinguishes "not found" from "not checked": conflating them would let a
// reader conclude a control is absent when in truth it was never assessed.
func renderPosture(w io.Writer, result *finding.Result, opts Options) error {
	if len(result.Checks) == 0 {
		return nil
	}
	mark := func(state finding.State) string {
		switch state {
		case finding.StateOK:
			return "\u2713"
		case finding.StateNotFound:
			return "\u2717"
		case finding.StateCheckFailed:
			return "!"
		case finding.StateNotChecked:
			return "\u2013"
		}
		return "?"
	}

	// Group by target so that a bulk run stays readable; a single flat list
	// would leave the reader unable to tell whose control was missing.
	byTarget := map[string][]string{}
	var order []string
	for _, c := range result.Checks {
		if _, seen := byTarget[c.Target]; !seen {
			order = append(order, c.Target)
		}
		byTarget[c.Target] = append(byTarget[c.Target],
			fmt.Sprintf("%s %s", c.Check, mark(c.State)))
	}

	if len(order) == 1 {
		fmt.Fprintf(w, "Posture: %s\n", strings.Join(byTarget[order[0]], "  "))
	} else {
		fmt.Fprintln(w, "Posture:")
		for _, target := range order {
			fmt.Fprintf(w, "  %-24s %s\n", target, strings.Join(byTarget[target], "  "))
		}
	}
	if !opts.Quiet {
		fmt.Fprintf(w, "         %s\n",
			"\u2713 present   \u2717 not found   ! check failed   \u2013 not checked")
	}
	return nil
}

// RenderCoverage groups diagnostics separately from findings. It is also used
// on stderr by hostname-only output, keeping both presentations consistent.
func RenderCoverage(w io.Writer, result *finding.Result) error {
	var text strings.Builder
	fmt.Fprintln(&text, "\nCoverage and warnings")
	fmt.Fprintln(&text, "---------------------")
	fmt.Fprintln(&text, "Results apply only to assessed assets; discovery is not exhaustive.")
	fmt.Fprintln(&text, "The grade describes assessed findings, not inventory completeness.")
	for _, c := range result.Checks {
		var lines []string
		seen := map[string]bool{}
		add := func(line string) {
			if !seen[line] {
				seen[line] = true
				lines = append(lines, line)
			}
		}
		if c.Observation != nil && c.Observation.Discovery != nil {
			d := c.Observation.Discovery
			add(fmt.Sprintf("Discovery: %d candidates, %d validated, %d omitted; %d generated guesses.",
				d.Candidates, len(d.Hosts), d.Omitted, d.Generated))
			for _, s := range d.Sources {
				add(fmt.Sprintf("Source %s: %s (%d hostnames)", s.Name, s.State, s.Count))
				if s.Error != "" {
					add("Warning: " + strings.TrimPrefix(s.Error, "error: "))
				}
				for _, warning := range s.Warnings {
					add("Warning: " + warning)
				}
			}
			for _, warning := range d.Warnings {
				add(warning)
			}
			if d.ActiveLimited {
				add("Warning: Active guessing reached its candidate budget.")
			}
			if d.ActiveSuppressed {
				add("Warning: Active guesses were suppressed by wildcard controls.")
			}
		}
		for _, r := range c.Records {
			if strings.HasPrefix(r, finding.RecordPrefixWarning) {
				warning := strings.TrimSpace(strings.TrimPrefix(r, finding.RecordPrefixWarning))
				duplicate := false
				if c.Observation != nil && c.Observation.Discovery != nil {
					for _, source := range c.Observation.Discovery.Sources {
						if source.Error != "" && warning == source.Name+": "+source.Error {
							duplicate = true
						}
					}
				}
				if !duplicate {
					add("Warning: " + warning)
				}
			}
		}
		if len(lines) == 0 && c.State != finding.StateCheckFailed && c.State != finding.StateNotChecked {
			continue
		}
		fmt.Fprintf(&text, "\n  %s / %s [%s]\n", c.Target, c.Check, c.State)
		for _, line := range lines {
			fmt.Fprintf(&text, "    %s\n", line)
		}
	}
	if len(result.Errors) > 0 {
		fmt.Fprintln(&text, "\n  Checks that could not complete:")
		for _, e := range result.Errors {
			fmt.Fprintf(&text, "    %s / %s [%s]: %s\n", e.Target, e.Check, e.Code, e.Message)
		}
	}
	_, err := io.WriteString(w, text.String())
	return err
}

func evidenceLine(e finding.Evidence) string {
	switch {
	case e.Type != "" && e.Name != "":
		return fmt.Sprintf("%s %s = %s", e.Name, e.Type, e.Value)
	case e.Name != "":
		return fmt.Sprintf("%s = %s", e.Name, e.Value)
	default:
		return e.Value
	}
}

// wrap breaks text at width, indenting continuation lines.
func wrap(text string, width int) string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return ""
	}
	var lines []string
	line := words[0]
	for _, word := range words[1:] {
		if len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = word
			continue
		}
		line += " " + word
	}
	lines = append(lines, line)
	return strings.Join(lines, "\n"+detailIndent)
}

// renderJSON writes the complete envelope.
func renderJSON(w io.Writer, result *finding.Result, opts Options) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if opts.Summary {
		return enc.Encode(summaryEnvelopeOf(result))
	}
	return enc.Encode(result)
}

// summaryEnvelope is the minimal shape emitted by --summary: enough for an
// agent to triage a portfolio cheaply and decide where to look closer.
type summaryEnvelope struct {
	SchemaVersion string            `json:"schema_version"`
	Tool          finding.ToolInfo  `json:"tool"`
	Targets       []string          `json:"targets"`
	Summary       finding.Summary   `json:"summary"`
	FindingIDs    []string          `json:"finding_ids"`
	States        map[string]string `json:"states,omitempty"`
	ErrorCount    int               `json:"error_count"`
}

func summaryEnvelopeOf(result *finding.Result) summaryEnvelope {
	ids := make([]string, 0, len(result.Findings))
	for _, f := range result.Findings {
		if !f.Suppressed {
			ids = append(ids, f.ID)
		}
	}
	states := map[string]string{}
	for _, c := range result.Checks {
		states[c.Check] = string(c.State)
	}
	return summaryEnvelope{
		SchemaVersion: result.SchemaVersion,
		Tool:          result.Tool,
		Targets:       result.Targets,
		Summary:       result.Summary,
		FindingIDs:    ids,
		States:        states,
		ErrorCount:    len(result.Errors),
	}
}

// renderNDJSON streams one JSON object per line: a leading meta record, then
// one record per finding, then one per error. This lets a consumer process
// incrementally and stop early, and keeps memory bounded for bulk runs.
func renderNDJSON(w io.Writer, result *finding.Result, opts Options) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	meta := map[string]any{
		"kind":           "meta",
		"schema_version": result.SchemaVersion,
		"tool":           result.Tool,
		"started_at":     result.StartedAt,
		"finished_at":    result.FinishedAt,
		"targets":        result.Targets,
		"resolvers":      result.Resolvers,
		"summary":        result.Summary,
	}
	if err := enc.Encode(meta); err != nil {
		return err
	}
	if opts.Summary {
		return nil
	}

	for _, f := range result.Findings {
		if err := enc.Encode(struct {
			Kind string `json:"kind"`
			finding.Finding
		}{Kind: "finding", Finding: f}); err != nil {
			return err
		}
	}
	for _, c := range result.Checks {
		if err := enc.Encode(struct {
			Kind string `json:"kind"`
			finding.CheckResult
		}{Kind: "check", CheckResult: c}); err != nil {
			return err
		}
	}
	for _, e := range result.Errors {
		if err := enc.Encode(struct {
			Kind string `json:"kind"`
			finding.CheckError
		}{Kind: "error", CheckError: e}); err != nil {
			return err
		}
	}
	return nil
}

// csvHeader is the fixed column order for CSV output.
var csvHeader = []string{
	"target", "id", "severity", "confidence", "check", "title",
	"description", "evidence", "remediation", "references", "tags", "suppressed",
}

func renderCSV(w io.Writer, result *finding.Result, _ Options) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, f := range result.Findings {
		evidence := make([]string, 0, len(f.Evidence))
		for _, e := range f.Evidence {
			evidence = append(evidence, evidenceLine(e))
		}
		row := []string{
			f.Target, f.ID, f.Severity.String(), f.Confidence.String(), f.Check, f.Title,
			f.Description, strings.Join(evidence, "; "), f.Remediation,
			strings.Join(f.References, " "), strings.Join(f.Tags, " "),
			strconv.FormatBool(f.Suppressed),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

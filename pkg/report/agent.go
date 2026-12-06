// Package report renders assessment results; agent.go implements the compact
// AI-agent output format (-o agent) with explicit four-state coverage and
// deterministic next steps.
package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/adedayo/vantage/pkg/finding"
)

// AgentEnvelope is the structured payload emitted by `-o agent` for AI coding
// agents and autonomous workflows.
type AgentEnvelope struct {
	SchemaVersion string                `json:"schema_version"`
	Tool          finding.ToolInfo      `json:"tool"`
	Status        string                `json:"status"` // clean, findings_detected, partial_failure
	Targets       []string              `json:"targets"`
	Summary       finding.Summary       `json:"summary"`
	Coverage      map[string]int        `json:"coverage"`
	Checks        []finding.CheckResult `json:"checks,omitempty"`
	Findings      []finding.Finding     `json:"findings"`
	Errors        []finding.CheckError  `json:"errors,omitempty"`
	NextSteps     []string              `json:"next_steps"`
}

// BuildAgentEnvelope turns a finalised finding.Result into an AgentEnvelope.
func BuildAgentEnvelope(result *finding.Result) AgentEnvelope {
	result.Finalise()

	cov := map[string]int{
		string(finding.StateOK):          0,
		string(finding.StateNotFound):    0,
		string(finding.StateNotChecked):  0,
		string(finding.StateCheckFailed): 0,
	}
	for _, c := range result.Checks {
		cov[string(c.State)]++
	}

	status := "clean"
	switch {
	case len(result.Errors) > 0 || cov[string(finding.StateCheckFailed)] > 0:
		status = "partial_failure"
	case result.Summary.Total > 0:
		status = "findings_detected"
	}

	var nextSteps []string
	switch {
	case result.Summary.Critical > 0 || result.Summary.High > 0:
		nextSteps = append(nextSteps,
			fmt.Sprintf("Address %d critical and %d high severity finding(s) first; run 'vantage explain <ID> -o json' for standard-cited remediation.",
				result.Summary.Critical, result.Summary.High))
	case result.Summary.Total > 0:
		nextSteps = append(nextSteps,
			"Review medium, low, and informational findings and run 'vantage explain <ID> -o json' for standard citations.")
	default:
		nextSteps = append(nextSteps,
			"No findings were raised on the checks that completed. Verify coverage counts before asserting completeness.")
	}
	if cov[string(finding.StateCheckFailed)] > 0 || len(result.Errors) > 0 {
		nextSteps = append(nextSteps,
			"One or more checks failed; retry transient errors or check resolver connectivity before treating absent results as clean.")
	}
	if cov[string(finding.StateNotChecked)] > 0 {
		nextSteps = append(nextSteps,
			"Some checks were not checked under the selected profile or flags; pass '--profile deep' or explicit '--checks' to widen coverage.")
	}

	return AgentEnvelope{
		SchemaVersion: result.SchemaVersion,
		Tool:          result.Tool,
		Status:        status,
		Targets:       result.Targets,
		Summary:       result.Summary,
		Coverage:      cov,
		Checks:        result.Checks,
		Findings:      result.Findings,
		Errors:        result.Errors,
		NextSteps:     nextSteps,
	}
}

func renderAgent(w io.Writer, result *finding.Result) error {
	env := BuildAgentEnvelope(result)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(env)
}

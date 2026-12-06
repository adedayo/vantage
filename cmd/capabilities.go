package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/pqc"
	"github.com/adedayo/vantage/pkg/report"
)

type capabilityManifest struct {
	SchemaVersion string              `json:"schema_version"`
	Tool          capabilityTool      `json:"tool"`
	Description   string              `json:"description"`
	Safety        capabilitySafety    `json:"safety"`
	Integrations  capabilityHarness   `json:"integrations"`
	Formats       []string            `json:"formats"`
	Schemas       []string            `json:"schemas"`
	PQCPolicies   []string            `json:"pqc_policies"`
	ExitCodes     map[string]string   `json:"exit_codes"`
	Guardrails    []string            `json:"guardrails"`
	Commands      []capabilityCommand `json:"commands"`
	Recipes       []capabilityRecipe  `json:"recipes"`
	CatalogueSize int                 `json:"catalogue_size"`
	Checks        []string            `json:"checks"`
}

type capabilityHarness struct {
	MCPStdio   string `json:"mcp_stdio"`
	MCPHTTP    string `json:"mcp_http"`
	AgentCLI   string `json:"agent_cli"`
	ScopeEnv   string `json:"scope_env"`
	SchemaCLI  string `json:"schema_cli"`
	ExplainCLI string `json:"explain_cli"`
}

type capabilityTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type capabilitySafety struct {
	ReadOnly              bool     `json:"read_only"`
	MutatesTarget         bool     `json:"mutates_target"`
	NetworkEgress         []string `json:"network_egress"`
	RequiresAuthorisation bool     `json:"requires_authorisation"`
}

type capabilityCommand struct {
	Name    string           `json:"name"`
	Use     string           `json:"use"`
	Short   string           `json:"short"`
	Aliases []string         `json:"aliases,omitempty"`
	Flags   []capabilityFlag `json:"flags,omitempty"`
}

type capabilityFlag struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand,omitempty"`
	Type      string `json:"type"`
	Default   string `json:"default,omitempty"`
	Usage     string `json:"usage"`
}

type capabilityRecipe struct {
	Intent  string   `json:"intent"`
	Command []string `json:"command"`
}

var capabilitiesFormat string

var capabilitiesCmd = &cobra.Command{
	Use:     "capabilities",
	Aliases: []string{"describe", "agent-info"},
	Short:   "Emit a machine-readable capability manifest for AI agents and automation.",
	Long: `Print a structured JSON (default) or compact Markdown manifest describing
vantage commands, flags, output formats (including agent and CycloneDX 1.6 CBOM),
MCP server configuration, JSON Schemas, PQC policy profiles, exit codes, safety
boundaries, and recommended agent recipes.

  vantage capabilities
  vantage describe --format markdown`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		manifest := buildCapabilityManifest()
		switch strings.ToLower(strings.TrimSpace(capabilitiesFormat)) {
		case "", "json":
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			return enc.Encode(manifest)
		case "markdown", "md":
			fmt.Print(renderCapabilitiesMarkdown(manifest))
			return nil
		default:
			return withExitCode(ExitUsage, fmt.Errorf("error: unsupported capabilities format %q (want json or markdown)", capabilitiesFormat))
		}
	},
}

func renderCapabilitiesMarkdown(m capabilityManifest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s (%s)\n\n%s\n\n", m.Tool.Name, m.Tool.Version, m.Description)
	fmt.Fprintf(&b, "## Agentic Integrations\n")
	fmt.Fprintf(&b, "- **MCP (stdio):** `%s`\n", m.Integrations.MCPStdio)
	fmt.Fprintf(&b, "- **MCP (loopback HTTP):** `%s`\n", m.Integrations.MCPHTTP)
	fmt.Fprintf(&b, "- **AI-agent CLI envelope:** `%s`\n", m.Integrations.AgentCLI)
	fmt.Fprintf(&b, "- **Scope guard env:** `%s` (or `--allow-domains` / `--deny-domains` / `--scope-file`)\n", m.Integrations.ScopeEnv)
	fmt.Fprintf(&b, "- **JSON Schemas:** `%s`\n\n", m.Integrations.SchemaCLI)
	fmt.Fprintf(&b, "## Formats & Policies\n")
	fmt.Fprintf(&b, "- **Formats:** %s\n", strings.Join(m.Formats, ", "))
	fmt.Fprintf(&b, "- **PQC Policies:** %s\n", strings.Join(m.PQCPolicies, ", "))
	fmt.Fprintf(&b, "- **Catalogue Rules:** %d across checks: %s\n\n", m.CatalogueSize, strings.Join(m.Checks, ", "))
	fmt.Fprintf(&b, "## Recommended Recipes\n")
	for _, r := range m.Recipes {
		fmt.Fprintf(&b, "- **%s:** `vantage %s`\n", r.Intent, strings.Join(r.Command, " "))
	}
	return b.String()
}

func buildCapabilityManifest() capabilityManifest {
	cmds := rootCmd.Commands()
	outCmds := make([]capabilityCommand, 0, len(cmds))
	for _, c := range cmds {
		if c.Hidden {
			continue
		}
		spec := capabilityCommand{
			Name:    c.Name(),
			Use:     c.Use,
			Short:   c.Short,
			Aliases: c.Aliases,
		}
		c.NonInheritedFlags().VisitAll(func(f *pflag.Flag) {
			if f.Hidden {
				return
			}
			spec.Flags = append(spec.Flags, capabilityFlag{
				Name:      f.Name,
				Shorthand: f.Shorthand,
				Type:      f.Value.Type(),
				Default:   f.DefValue,
				Usage:     f.Usage,
			})
		})
		outCmds = append(outCmds, spec)
	}

	return capabilityManifest{
		SchemaVersion: "1.0",
		Tool: capabilityTool{
			Name:    "vantage",
			Version: versionString(),
		},
		Description: "Standalone external attack surface and Post-Quantum Cryptography (PQC) auditor for CLI, MCP AI agents, and Go tooling.",
		Safety: capabilitySafety{
			ReadOnly:              true,
			MutatesTarget:         false,
			NetworkEgress:         []string{"dns", "https", "tls", "starttls", "ssh", "third-party"},
			RequiresAuthorisation: true,
		},
		Integrations: capabilityHarness{
			MCPStdio:   "vantage mcp serve",
			MCPHTTP:    "vantage mcp serve --http 127.0.0.1:8787",
			AgentCLI:   "vantage audit <domain> -o agent",
			ScopeEnv:   "VANTAGE_SCOPE_FILE",
			SchemaCLI:  "vantage schema [result|finding|cbom|manifest]",
			ExplainCLI: "vantage explain <finding-id> -o json",
		},
		Formats: report.Formats(),
		Schemas: []string{"result", "finding", "cbom", "manifest"},
		PQCPolicies: []string{
			string(pqc.PolicyNISTIR8547),
			string(pqc.PolicyCNSA20),
			string(pqc.PolicyNCSCUK),
		},
		ExitCodes: map[string]string{
			"0": "Completed; nothing met the --fail-on threshold.",
			"1": "Runtime error.",
			"2": "Usage or scope error (invalid flag, missing argument, or out-of-scope target).",
			"3": "Completed; one or more findings met or exceeded --fail-on.",
			"4": "Completed with partial results (one or more checks failed).",
		},
		Guardrails: []string{
			"Read-only and non-destructive: never authenticates, brute-forces, or mutates target infrastructure.",
			"Four-state coverage (ok, not_found, not_checked, check_failed): never treat unassessed or failed checks as healthy.",
			"Scope boundaries (--allow-domains, --deny-domains, --scope-file, VANTAGE_SCOPE_FILE) fail closed with explicit OUT_OF_SCOPE refusals.",
			"Stdout emits only machine-readable data in structured formats; progress and diagnostics go exclusively to stderr.",
		},
		Commands: outCmds,
		Recipes: []capabilityRecipe{
			{
				Intent:  "Audit a domain for AI-agent triage with four-state coverage and next steps",
				Command: []string{"audit", "example.com", "-o", "agent"},
			},
			{
				Intent:  "Cheaply triage a portfolio with summary-only JSON",
				Command: []string{"audit", "--domains-file", "domains.txt", "--summary", "-o", "ndjson"},
			},
			{
				Intent:  "Audit TLS post-quantum hybrid key exchange and emit a CycloneDX 1.6 CBOM",
				Command: []string{"crypto", "example.com:443", "--policy", "nist-ir-8547", "-o", "cbom"},
			},
			{
				Intent:  "Audit SSH KEXINIT algorithms for post-quantum hybrid key exchange without authenticating",
				Command: []string{"crypto", "bastion.example.com", "--ssh", "-o", "agent"},
			},
			{
				Intent:  "Explain a finding identifier with reviewed RFC/NIST remediation guidance",
				Command: []string{"explain", "SURF-CRYPTO-001", "-o", "json"},
			},
			{
				Intent:  "Start a standalone MCP server over stdio for AI coding agents",
				Command: []string{"mcp", "serve", "--allow-domains", "example.com"},
			},
		},
		CatalogueSize: len(finding.Catalogue()),
		Checks:        finding.Checks(),
	}
}

func init() {
	capabilitiesCmd.Flags().StringVar(&capabilitiesFormat, "format", "json",
		"Manifest format: json or markdown.")
	rootCmd.AddCommand(capabilitiesCmd)
}

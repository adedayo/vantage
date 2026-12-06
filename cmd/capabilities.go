package cmd

import (
	"encoding/json"
	"os"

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
	Formats       []string            `json:"formats"`
	PQCPolicies   []string            `json:"pqc_policies"`
	ExitCodes     map[string]string   `json:"exit_codes"`
	Commands      []capabilityCommand `json:"commands"`
	Recipes       []capabilityRecipe  `json:"recipes"`
	CatalogueSize int                 `json:"catalogue_size"`
	Checks        []string            `json:"checks"`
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

var capabilitiesCmd = &cobra.Command{
	Use:     "capabilities",
	Aliases: []string{"describe", "agent-info"},
	Short:   "Emit a machine-readable capability manifest for AI agents and automation.",
	Long: `Print a structured JSON manifest describing vantage commands, flags,
output formats (including CycloneDX 1.6 CBOM), PQC policy profiles, exit codes,
safety boundaries, and recommended agent recipes.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		manifest := buildCapabilityManifest()
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(manifest)
	},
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
		Description: "Audit external attack surface posture across DNS, email authentication, certificates, and transport PQC cryptography.",
		Safety: capabilitySafety{
			ReadOnly:              true,
			MutatesTarget:         false,
			NetworkEgress:         []string{"dns", "https", "tls", "starttls", "ssh", "third-party"},
			RequiresAuthorisation: true,
		},
		Formats: report.Formats(),
		PQCPolicies: []string{
			string(pqc.PolicyNISTIR8547),
			string(pqc.PolicyCNSA20),
			string(pqc.PolicyNCSCUK),
		},
		ExitCodes: map[string]string{
			"0": "Completed; nothing met the --fail-on threshold.",
			"1": "Runtime error.",
			"2": "Usage error (invalid flag or argument).",
			"3": "Completed; one or more findings met or exceeded --fail-on.",
			"4": "Completed with partial results (one or more checks failed).",
		},
		Commands: outCmds,
		Recipes: []capabilityRecipe{
			{
				Intent:  "Audit a domain's external DNS and email posture as JSON",
				Command: []string{"audit", "example.com", "-o", "json"},
			},
			{
				Intent:  "Audit TLS post-quantum hybrid key exchange and emit a CycloneDX 1.6 CBOM",
				Command: []string{"crypto", "example.com:443", "--policy", "nist-ir-8547", "-o", "cbom"},
			},
			{
				Intent:  "Audit SSH KEXINIT algorithms for post-quantum hybrid key exchange without authenticating",
				Command: []string{"crypto", "bastion.example.com", "--ssh", "-o", "json"},
			},
			{
				Intent:  "Explain a finding identifier with reviewed remediation guidance",
				Command: []string{"explain", "SURF-CRYPTO-001", "-o", "json"},
			},
		},
		CatalogueSize: len(finding.Catalogue()),
		Checks:        finding.Checks(),
	}
}

func init() {
	rootCmd.AddCommand(capabilitiesCmd)
}

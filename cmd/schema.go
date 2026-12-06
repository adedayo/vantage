package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/adedayo/vantage/pkg/mcp"
)

var schemaCmd = &cobra.Command{
	Use:   "schema [result|finding|cbom|manifest]",
	Short: "Emit JSON Schema (draft 2020-12) for Vantage's structured outputs.",
	Long: `Print JSON Schema (draft 2020-12) definitions for Vantage's machine-readable
documents so AI agents, CI pipelines, and external tooling can validate outputs
offline without guessing field shapes.

When called without an argument, prints all available schema names and URIs.

  vantage schema result
  vantage schema finding
  vantage schema cbom
  vantage schema manifest`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		schemas := mcp.Schemas()
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)

		if len(args) == 0 {
			names := make([]string, 0, len(schemas))
			for k := range schemas {
				names = append(names, k)
			}
			sort.Strings(names)
			return enc.Encode(map[string]any{
				"schemas": names,
				"uris":    []string{"vantage://schema/cbom", "vantage://schema/finding", "vantage://schema/manifest", "vantage://schema/result"},
			})
		}

		name := strings.ToLower(strings.TrimSpace(args[0]))
		sc, ok := schemas[name]
		if !ok {
			return withExitCode(ExitUsage, fmt.Errorf("error: unknown schema %q (want one of: result, finding, cbom, manifest)", args[0]))
		}
		return enc.Encode(sc)
	},
}

func init() {
	rootCmd.AddCommand(schemaCmd)
}

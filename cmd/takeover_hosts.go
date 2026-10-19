package cmd

import (
	"fmt"
	"io"
	"sort"

	"github.com/spf13/cobra"

	"github.com/adedayo/vantage/pkg/discovery"
	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/report"
)

func validateTakeoverHostOutput(cmd *cobra.Command) error {
	if !auditTakeoverHosts {
		return nil
	}
	for _, name := range []string{"format", "summary", "fields", "no-catalogue-text", "findings"} {
		if cmd.Flags().Changed(name) || cmd.InheritedFlags().Changed(name) {
			return fmt.Errorf("error: --takeover-hosts cannot be combined with --%s", name)
		}
	}
	return nil
}

func takeoverHosts(result *finding.Result, min finding.Severity) []string {
	seen := map[string]bool{}
	for _, f := range result.Findings {
		if f.Suppressed || f.Confidence != finding.ConfidenceHigh || f.Severity < min {
			continue
		}
		for _, evidence := range f.Evidence {
			host := ""
			switch f.ID {
			case "SURF-TKO-001", "SURF-TKO-002":
				if evidence.Kind == "dns-record" && evidence.Type == "CNAME" {
					host = evidence.Name
				}
			case "SURF-DANGLE-001":
				if evidence.Name == "dangle.host" {
					host = evidence.Value
				}
			}
			// The finding target is often the parent zone, not the affected
			// hostname. Never substitute it when host evidence is absent.
			if host = discovery.Normalise(f.Target, host); host != "" {
				seen[host] = true
			}
		}
	}
	hosts := make([]string, 0, len(seen))
	for host := range seen {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return hosts
}

func emitTakeoverHosts(stdout, stderr io.Writer, result *finding.Result) error {
	min, err := finding.ParseSeverity(minSeverity)
	if err != nil {
		return withExitCode(ExitUsage, err)
	}
	threshold, thresholdSet, err := failOn()
	if err != nil {
		return err
	}
	result.Finalise()
	hosts := takeoverHosts(result, min)
	for _, host := range hosts {
		if _, err := fmt.Fprintln(stdout, host); err != nil {
			return withExitCode(ExitError, err)
		}
	}
	if _, err := fmt.Fprintf(stderr, "\nResults: %d hostname(s) with strong takeover indicators listed on stdout.\nTakeover indicators only; claimability is not proven. An empty list is not proof of safety.\n", len(hosts)); err != nil {
		return withExitCode(ExitError, err)
	}
	if err := report.RenderCoverage(stderr, result); err != nil {
		return withExitCode(ExitError, err)
	}
	if code := resultExitCode(result, threshold, thresholdSet); code != ExitOK {
		return &silentExit{code: code}
	}
	return nil
}

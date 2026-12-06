package cmd

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adedayo/vantage/pkg/analyse"
	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/pqc"
	"github.com/adedayo/vantage/pkg/probe"
)

var (
	cryptoPolicy   string
	cryptoPort     uint16
	cryptoSSH      bool
	cryptoStartTLS string
	cryptoTimeout  time.Duration
)

var cryptoCmd = &cobra.Command{
	Use:   "crypto <host[:port]>",
	Short: "Audit transport-level PQC readiness on TLS, STARTTLS, or SSH endpoints.",
	Long: `Perform a bounded, non-authenticating transport cryptography and Post-Quantum
Cryptography (PQC) readiness check against a host.

Inspects negotiated TLS key-exchange groups (such as X25519MLKEM768), TLS 1.3 vs
TLS 1.2 capability, certificate chain public keys and signature algorithms,
certificate lifetime agility, or SSH KEXINIT advertisements. Supports CycloneDX
1.6 CBOM output via -o cbom.

  vantage crypto example.com
  vantage crypto example.com:443 --policy cnsa-2.0 -o cbom
  vantage crypto bastion.example.com --ssh
  vantage crypto mail.example.com --starttls smtp --port 25`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		policy, err := pqc.ParsePolicyProfile(cryptoPolicy)
		if err != nil {
			return withExitCode(ExitUsage, err)
		}

		host, port, err := parseCryptoTarget(args[0], cryptoPort, cryptoSSH, cryptoStartTLS)
		if err != nil {
			return withExitCode(ExitUsage, err)
		}

		scopePolicy, err := loadCLIScope()
		if err != nil {
			return err
		}
		if err := scopePolicy.Check(host); err != nil {
			return withExitCode(ExitUsage, fmt.Errorf("error: %s: %w", finding.ErrCodeOutOfScope, err))
		}

		req := probe.Request{
			Target: probe.Target{Host: host, Port: port, Protocol: "tls", Service: "tls"},
			Layer:  observation.ServiceLayerTLS,
		}
		if cryptoSSH {
			req.Target.Protocol = "ssh"
			req.Target.Service = "ssh"
			req.Layer = observation.ServiceLayerSSH
		} else if cryptoStartTLS != "" {
			req.Target.Protocol = strings.ToLower(strings.TrimSpace(cryptoStartTLS))
			req.Target.Service = req.Target.Protocol
			req.Layer = observation.ServiceLayerStartTLS
		}

		prober := probe.ServiceProber{
			Profile: probe.Profile{
				Name:        "crypto-audit",
				Timeout:     cryptoTimeout,
				ProbeCrypto: true,
			},
		}
		obs := prober.Probe(cmd.Context(), req)

		res := finding.NewResult("vantage", versionString())
		targetLabel := fmt.Sprintf("%s:%d", host, port)
		res.AddTarget(targetLabel)

		findings, cryptoObs := analyse.ServiceCrypto(analyse.Origin{Target: targetLabel}, []observation.ServiceObservation{obs}, policy)
		res.Add(findings...)

		state := finding.StateCheckFailed
		switch obs.State {
		case observation.ServiceResponding:
			state = finding.StateOK
		case observation.ServiceNotResponding:
			state = finding.StateNotFound
		}
		res.Checks = append(res.Checks, finding.CheckResult{
			Check:       "crypto",
			Target:      targetLabel,
			State:       state,
			Observation: &finding.Observation{Crypto: cryptoObs},
		})
		res.Finalise()

		return emit(res)
	},
}

func parseCryptoTarget(raw string, explicitPort uint16, isSSH bool, startTLS string) (string, uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, fmt.Errorf("error: target host is required")
	}
	host := raw
	port := explicitPort
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host = h
		parsed, err := strconv.ParseUint(p, 10, 16)
		if err != nil || parsed == 0 {
			return "", 0, fmt.Errorf("error: invalid port %q", p)
		}
		port = uint16(parsed)
	}
	if port == 0 {
		switch {
		case isSSH:
			port = 22
		case strings.EqualFold(startTLS, "smtp"):
			port = 25
		case strings.EqualFold(startTLS, "imap"):
			port = 143
		case strings.EqualFold(startTLS, "pop3"):
			port = 110
		default:
			port = 443
		}
	}
	return host, port, nil
}

func init() {
	rootCmd.AddCommand(cryptoCmd)
	cryptoCmd.Flags().StringVar(&cryptoPolicy, "policy", string(pqc.PolicyNISTIR8547),
		"PQC policy profile: nist-ir-8547, cnsa-2.0, or ncsc-uk.")
	cryptoCmd.Flags().Uint16Var(&cryptoPort, "port", 0,
		"Target TCP port (defaults to 443 for TLS, 22 for --ssh, 25/143/110 for --starttls).")
	cryptoCmd.Flags().BoolVar(&cryptoSSH, "ssh", false,
		"Probe SSH KEXINIT algorithms instead of TLS.")
	cryptoCmd.Flags().StringVar(&cryptoStartTLS, "starttls", "",
		"Probe STARTTLS upgrade on smtp, imap, or pop3.")
	cryptoCmd.Flags().DurationVar(&cryptoTimeout, "probe-timeout", probe.DefaultTimeout,
		"Per-handshake timeout for transport probes.")
}

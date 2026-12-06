package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/adedayo/vantage/pkg/mcp"
	"github.com/adedayo/vantage/pkg/probe"
)

var (
	mcpHTTPAddr     string
	mcpNoNetwork    bool
	mcpMaxTargets   int
	mcpProbeTimeout time.Duration
)

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Run Vantage as a Model Context Protocol (MCP) server for AI agents.",
	Long: `Expose Vantage's DNS, email authentication, attack-surface, and transport PQC
audits over the Model Context Protocol (MCP) so AI coding agents and external
orchestrators can drive Vantage directly with structured JSON outputs, finding
catalogue lookups, and CycloneDX 1.6 CBOM generation.`,
}

var mcpServeCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the Vantage MCP server (stdio by default, or loopback --http).",
	Long: `Start a standalone MCP JSON-RPC 2.0 server over stdin/stdout (default) or an
opt-in loopback Streamable HTTP endpoint (--http 127.0.0.1:8787).

Use --allow-domains, --deny-domains, or --scope-file (or VANTAGE_SCOPE_FILE) to
enforce strict target boundaries for autonomous agent invocations.

  vantage mcp serve
  vantage mcp serve --allow-domains example.com --no-network
  vantage mcp serve --http 127.0.0.1:8787 --scope-file ./scope.txt`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		policy, err := loadCLIScope()
		if err != nil {
			return err
		}
		assessor, err := newAssessor()
		if err != nil {
			return err
		}

		srv := mcp.NewServer(mcp.Options{
			Assessor:     assessor,
			Scope:        policy,
			NoNetwork:    mcpNoNetwork,
			MaxTargets:   mcpMaxTargets,
			Version:      versionString(),
			ProbeTimeout: mcpProbeTimeout,
			Capabilities: func() any { return buildCapabilityManifest() },
		})

		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		addr := strings.TrimSpace(mcpHTTPAddr)
		if addr == "" {
			if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
				return withExitCode(ExitError, err)
			}
			return nil
		}

		if err := validateLoopbackAddr(addr); err != nil {
			return withExitCode(ExitUsage, err)
		}
		httpSrv := &http.Server{
			Addr:              addr,
			Handler:           srv.HTTPHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
		}()
		fmt.Fprintf(os.Stderr, "vantage MCP HTTP server listening on http://%s/mcp\n", addr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			return withExitCode(ExitError, err)
		}
		return nil
	},
}

func validateLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("error: invalid --http address %q (expected host:port, e.g. 127.0.0.1:8787)", addr)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("error: --http must bind to a loopback address (127.0.0.1, ::1, or localhost), got %q", host)
	}
	return nil
}

func init() {
	mcpServeCmd.Flags().StringVar(&mcpHTTPAddr, "http", "",
		"Serve Streamable HTTP MCP on a loopback address (for example 127.0.0.1:8787) instead of stdio.")
	mcpServeCmd.Flags().BoolVar(&mcpNoNetwork, "no-network", false,
		"Restrict DNS audits to resolver queries only (disable HTTPS/third-party egress).")
	mcpServeCmd.Flags().IntVar(&mcpMaxTargets, "max-targets", 100,
		"Maximum targets allowed in a single MCP audit call.")
	mcpServeCmd.Flags().DurationVar(&mcpProbeTimeout, "probe-timeout", probe.DefaultTimeout,
		"Per-handshake timeout for transport crypto probes.")

	mcpCmd.AddCommand(mcpServeCmd)
	rootCmd.AddCommand(mcpCmd)
}

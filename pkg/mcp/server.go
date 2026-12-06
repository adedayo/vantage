package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adedayo/vantage/pkg/analyse"
	"github.com/adedayo/vantage/pkg/audit"
	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/pqc"
	"github.com/adedayo/vantage/pkg/probe"
	"github.com/adedayo/vantage/pkg/report"
	"github.com/adedayo/vantage/pkg/scope"
)

const serverInstructions = `Vantage is a read-only external attack surface and Post-Quantum Cryptography (PQC) auditor.

Recommended AI agent workflows:
1. For domain DNS/email/attack-surface posture, call vantage_audit_domain (start with profile="standard" or "email" and summary=true for cheap triage).
2. For transport PQC readiness (TLS 1.3 ML-KEM hybrid key exchange, STARTTLS, or non-authenticating SSH KEXINIT), call vantage_crypto_audit with includeCBOM=true when you need a CycloneDX 1.6 CBOM.
3. Call vantage_explain_finding for reviewed, RFC/NIST-cited remediation rather than inventing security guidance.
4. Always respect four-state coverage (ok, not_found, not_checked, check_failed): never report a not_checked or check_failed control as healthy.`

// Options configures a standalone Vantage MCP server.
type Options struct {
	Assessor     audit.Assessor
	Prober       probe.Prober
	Scope        scope.Policy
	NoNetwork    bool
	MaxTargets   int
	Version      string
	Capabilities func() any
	ProbeTimeout time.Duration
}

// Server serves Vantage capabilities over MCP stdio or Streamable HTTP.
type Server struct {
	opts Options
}

// NewServer constructs a Vantage MCP server.
func NewServer(opts Options) *Server {
	if opts.Version == "" {
		opts.Version = "dev"
	}
	if opts.MaxTargets <= 0 {
		opts.MaxTargets = 100
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = probe.DefaultTimeout
	}
	if opts.Prober == nil {
		var guard probe.ScopeGuard
		if opts.Scope.Active() {
			guard = func(t probe.Target) error {
				return opts.Scope.Check(t.Host)
			}
		}
		opts.Prober = &probe.ServiceProber{
			Profile: probe.Profile{
				Name:        "mcp-crypto-audit",
				Timeout:     opts.ProbeTimeout,
				ProbeCrypto: true,
				Allow:       guard,
			},
		}
	}
	return &Server{opts: opts}
}

// ServeStdio serves newline-delimited JSON-RPC 2.0 MCP messages over r and w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	reader := bufio.NewReader(r)
	var writeMu sync.Mutex

	writeLine := func(data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if _, err := w.Write(data); err != nil {
			return err
		}
		_, err := w.Write([]byte("\n"))
		return err
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				if respBytes, send := s.HandleMessage(ctx, trimmed); send {
					if wErr := writeLine(respBytes); wErr != nil {
						return wErr
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// HTTPHandler returns a Streamable HTTP handler for POST /mcp (JSON-RPC 2.0)
// and GET /healthz.
func (s *Server) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","tool":"vantage-mcp"}`))
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		respBytes, send := s.HandleMessage(r.Context(), body)
		if !send {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
	})
	return mux
}

// HandleMessage processes one JSON-RPC 2.0 request or batch array.
func (s *Server) HandleMessage(ctx context.Context, raw []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	if trimmed[0] == '[' {
		var reqs []Request
		if err := json.Unmarshal(trimmed, &reqs); err != nil {
			return mustMarshal(errResp(nil, ErrCodeParseError, "parse error: "+err.Error())), true
		}
		if len(reqs) == 0 {
			return mustMarshal(errResp(nil, ErrCodeInvalidRequest, "empty batch")), true
		}
		var resps []Response
		for i := range reqs {
			if resp := s.dispatch(ctx, &reqs[i]); resp != nil {
				resps = append(resps, *resp)
			}
		}
		if len(resps) == 0 {
			return nil, false
		}
		b, _ := json.Marshal(resps)
		return b, true
	}

	var req Request
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return mustMarshal(errResp(nil, ErrCodeParseError, "parse error: "+err.Error())), true
	}
	resp := s.dispatch(ctx, &req)
	if resp == nil {
		return nil, false
	}
	return mustMarshal(resp), true
}

func (s *Server) dispatch(ctx context.Context, req *Request) *Response {
	if req.JSONRPC != "" && req.JSONRPC != jsonRPCVersion {
		return errResp(req.ID, ErrCodeInvalidRequest, "jsonrpc must be 2.0")
	}
	// Notifications have no ID and receive no response.
	isNotification := len(bytes.TrimSpace(req.ID)) == 0

	switch req.Method {
	case methodInit:
		return okResp(req.ID, map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{"listChanged": false},
				"prompts":   map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				fkName:    "vantage",
				fkVersion: s.opts.Version,
			},
			"instructions": serverInstructions,
		})
	case methodInitNotify, methodCancelNote:
		return nil
	case "ping":
		return okResp(req.ID, map[string]any{})
	case "tools/list":
		return okResp(req.ID, map[string]any{"tools": s.tools()})
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return errResp(req.ID, ErrCodeInvalidParams, "invalid tools/call params: "+err.Error())
		}
		result, rpcErr := s.callTool(ctx, params.Name, params.Arguments)
		if rpcErr != nil {
			return &Response{JSONRPC: jsonRPCVersion, ID: req.ID, Error: rpcErr}
		}
		return okResp(req.ID, result)
	case "resources/list":
		return okResp(req.ID, map[string]any{"resources": s.resources()})
	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return errResp(req.ID, ErrCodeInvalidParams, "invalid resources/read params: "+err.Error())
		}
		contents, rpcErr := s.readResource(params.URI)
		if rpcErr != nil {
			return &Response{JSONRPC: jsonRPCVersion, ID: req.ID, Error: rpcErr}
		}
		return okResp(req.ID, map[string]any{"contents": contents})
	case "prompts/list":
		return okResp(req.ID, map[string]any{"prompts": s.prompts()})
	case "prompts/get":
		var params struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return errResp(req.ID, ErrCodeInvalidParams, "invalid prompts/get params: "+err.Error())
		}
		prompt, rpcErr := s.getPrompt(params.Name, params.Arguments)
		if rpcErr != nil {
			return &Response{JSONRPC: jsonRPCVersion, ID: req.ID, Error: rpcErr}
		}
		return okResp(req.ID, prompt)
	default:
		if isNotification {
			return nil
		}
		return errResp(req.ID, ErrCodeMethodNotFound, "unknown method: "+req.Method)
	}
}

func (s *Server) tools() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "vantage_audit_domain",
			Description: "Read-only external DNS, email authentication, and attack-surface audit for one or more domains. Returns four-state coverage (ok, not_found, not_checked, check_failed), prioritised findings, and next steps.",
			InputSchema: map[string]any{
				skType:     skObject,
				skRequired: []string{fkDomain},
				skProperties: map[string]any{
					fkDomain:        strProp("Primary domain to audit (e.g. example.com)."),
					"domains":       strArrayProp("Optional additional domains (subject to max-targets cap)."),
					"profile":       enumProp([]string{"quick", "standard", "deep", "email", "surface"}, "standard"),
					"checks":        strArrayProp("Explicit subset of check names to run."),
					"skipChecks":    strArrayProp(""),
					"dkimSelectors": strArrayProp(""),
					fkNoNetwork:     boolProp("Restrict to DNS-only queries (skip HTTPS/third-party egress)."),
					"summary":       boolProp("Return compact summary and coverage counts only."),
				},
			},
		},
		{
			Name:        "vantage_check_email_security",
			Description: "Read-only focused email spoofing and transport security check (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI, MX) for a domain.",
			InputSchema: map[string]any{
				skType:     skObject,
				skRequired: []string{fkDomain},
				skProperties: map[string]any{
					fkDomain:        strProp(""),
					"dkimSelectors": strArrayProp(""),
					fkNoNetwork:     boolProp(""),
				},
			},
		},
		{
			Name:        "vantage_check_attack_surface",
			Description: "Read-only external DNS attack-surface check (delegation, DNSSEC, CAA, wildcard, subdomain takeover, and provider attribution).",
			InputSchema: map[string]any{
				skType:     skObject,
				skRequired: []string{fkDomain},
				skProperties: map[string]any{
					fkDomain:    strProp(""),
					"hosts":     strArrayProp(""),
					fkNoNetwork: boolProp(""),
				},
			},
		},
		{
			Name:        "vantage_crypto_audit",
			Description: "Read-only, non-authenticating transport Post-Quantum Cryptography (PQC) audit for TLS, STARTTLS, or SSH KEXINIT endpoints. Evaluates hybrid ML-KEM key exchange, TLS 1.3 agility, certificate chains, and emits optional CycloneDX 1.6 CBOM.",
			InputSchema: map[string]any{
				skType:     skObject,
				skRequired: []string{"host"},
				skProperties: map[string]any{
					"host":             strProp("Target hostname or host:port."),
					"port":             intProp("Optional TCP port (defaults to 443 for tls, 22 for ssh, 25/143/110 for starttls)."),
					"mode":             enumProp([]string{modeTLS, modeSSH, modeStartTLS}, modeTLS),
					"starttlsProtocol": enumProp([]string{"smtp", "imap", "pop3"}, "smtp"),
					"policy":           enumProp([]string{"nist-ir-8547", "cnsa-2.0", "ncsc-uk"}, "nist-ir-8547"),
					"includeCBOM":      boolProp("Include a CycloneDX 1.6 CBOM JSON object in the response."),
				},
			},
		},
		{
			Name:        "vantage_explain_finding",
			Description: "Offline deterministic lookup of a Vantage finding ID (for example SURF-CRYPTO-001 or SURF-SPF-004) with standard citations and reviewed remediation guidance.",
			InputSchema: map[string]any{
				skType:     skObject,
				skRequired: []string{"id"},
				skProperties: map[string]any{
					"id": strProp("Finding identifier such as SURF-CRYPTO-001 or SURF-DMARC-001."),
				},
			},
		},
		{
			Name:        "vantage_list_catalogue",
			Description: "Offline listing of all Vantage finding catalogue identifiers, optionally filtered by check family (for example crypto, spf, dmarc, dnssec).",
			InputSchema: map[string]any{
				skType: skObject,
				skProperties: map[string]any{
					fkCheck: strProp("Optional check family filter."),
				},
			},
		},
		{
			Name:        "vantage_lookup_record",
			Description: "Read-only targeted single-check lookup (spf, dmarc, dkim, dnssec, caa, mtasts, tlsrpt, bimi, mx, ptr) for a domain.",
			InputSchema: map[string]any{
				skType:     skObject,
				skRequired: []string{fkDomain, fkCheck},
				skProperties: map[string]any{
					fkDomain:    strProp(""),
					fkCheck:     strProp("Single check name (spf, dmarc, dkim, dnssec, caa, mtasts, tlsrpt, bimi, mx, ptr)."),
					fkNoNetwork: boolProp(""),
				},
			},
		},
	}
}

func (s *Server) resources() []ResourceDefinition {
	return []ResourceDefinition{
		{URI: "vantage://capabilities", Name: "Vantage Capabilities Manifest", Description: "Machine-readable commands, flags, safety boundaries, and PQC policies.", MimeType: mimeJSON},
		{URI: "vantage://catalogue", Name: "Vantage Finding Catalogue", Description: "Complete reviewed catalogue of SURF-* finding definitions.", MimeType: mimeJSON},
		{URI: "vantage://schema/result", Name: "Result Envelope JSON Schema", MimeType: mimeJSONSchema},
		{URI: "vantage://schema/finding", Name: "Finding JSON Schema", MimeType: mimeJSONSchema},
		{URI: "vantage://schema/cbom", Name: "CycloneDX 1.6 CBOM JSON Schema", MimeType: mimeJSONSchema},
		{URI: "vantage://schema/manifest", Name: "Capabilities Manifest JSON Schema", MimeType: mimeJSONSchema},
	}
}

func (s *Server) readResource(uri string) ([]map[string]any, *RPCError) {
	switch uri {
	case "vantage://capabilities":
		var payload any
		if s.opts.Capabilities != nil {
			payload = s.opts.Capabilities()
		} else {
			payload = map[string]any{
				fkSchemaVersion: "1.0",
				fkTool:          map[string]string{fkName: "vantage", fkVersion: s.opts.Version},
				"formats":       report.Formats(),
				"checks":        finding.Checks(),
			}
		}
		return jsonResource(uri, mimeJSON, payload), nil
	case "vantage://catalogue":
		return jsonResource(uri, mimeJSON, finding.Catalogue()), nil
	default:
		if strings.HasPrefix(uri, "vantage://schema/") {
			name := strings.TrimPrefix(uri, "vantage://schema/")
			if sc, ok := Schemas()[name]; ok {
				return jsonResource(uri, mimeJSONSchema, sc), nil
			}
		}
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "unknown resource URI: " + uri}
	}
}

func (s *Server) prompts() []PromptDefinition {
	return []PromptDefinition{
		{
			Name:        "assess_email_spoofing_risk",
			Description: "Structured workflow to audit SPF, DKIM, DMARC, MTA-STS, and TLS-RPT spoofing risk for a domain.",
			Arguments:   []PromptArgument{{Name: fkDomain, Description: "Target domain name", Required: true}},
		},
		{
			Name:        "audit_pqc_readiness",
			Description: "Structured workflow to audit TLS/SSH Post-Quantum Cryptography (PQC) readiness and generate a CycloneDX 1.6 CBOM.",
			Arguments: []PromptArgument{
				{Name: "host", Description: "Target host or host:port", Required: true},
				{Name: "policy", Description: "Policy profile (nist-ir-8547, cnsa-2.0, ncsc-uk)", Required: false},
			},
		},
		{
			Name:        "triage_attack_surface",
			Description: "Structured workflow to assess external DNS exposure, dangling records, and transport cryptography.",
			Arguments:   []PromptArgument{{Name: fkDomain, Description: "Target domain name", Required: true}},
		},
	}
}

func (s *Server) getPrompt(name string, args map[string]string) (map[string]any, *RPCError) {
	switch name {
	case "assess_email_spoofing_risk":
		domain := strings.TrimSpace(args[fkDomain])
		if domain == "" {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "domain argument is required"}
		}
		return promptResponse(fmt.Sprintf(
			"Assess email spoofing risk for %s:\n1. Call vantage_check_email_security with domain=%q.\n2. Inspect four-state coverage (ok, not_found, not_checked, check_failed); never treat not_checked or check_failed as passing.\n3. For every finding, call vantage_explain_finding to retrieve RFC-cited remediation.\n4. Summarise urgent spoofing gaps and exact DNS changes.",
			domain, domain)), nil
	case "audit_pqc_readiness":
		host := strings.TrimSpace(args["host"])
		if host == "" {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "host argument is required"}
		}
		policy := strings.TrimSpace(args["policy"])
		if policy == "" {
			policy = string(pqc.PolicyNISTIR8547)
		}
		return promptResponse(fmt.Sprintf(
			"Audit Post-Quantum Cryptography readiness for %s under policy %s:\n1. Call vantage_crypto_audit with host=%q, mode=\"tls\", policy=%q, includeCBOM=true.\n2. If SSH is exposed, also call vantage_crypto_audit with mode=\"ssh\".\n3. Separate HNDL key-exchange findings (SURF-CRYPTO-001/008) and classically broken crypto (SURF-CRYPTO-003/006/009) from informational WebPKI signature inventory (SURF-CRYPTO-005).\n4. Call vantage_explain_finding for each active finding ID.",
			host, policy, host, policy)), nil
	case "triage_attack_surface":
		domain := strings.TrimSpace(args[fkDomain])
		if domain == "" {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "domain argument is required"}
		}
		return promptResponse(fmt.Sprintf(
			"Triage external attack surface for %s:\n1. Call vantage_audit_domain with domain=%q and profile=\"standard\".\n2. Call vantage_crypto_audit with host=%q, mode=\"tls\", includeCBOM=true.\n3. Prioritise high/critical findings and highlight any check_failed or not_checked coverage gaps.",
			domain, domain, domain)), nil
	default:
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "unknown prompt: " + name}
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (*CallToolResult, *RPCError) {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}

	switch name {
	case "vantage_explain_finding":
		var req struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "invalid arguments: " + err.Error()}
		}
		entry, ok := finding.Lookup(strings.ToUpper(strings.TrimSpace(req.ID)))
		if !ok {
			return toolError(fmt.Sprintf("unknown finding ID %q", req.ID)), nil
		}
		return toolOK(entry), nil

	case "vantage_list_catalogue":
		var req struct {
			Check string `json:"check"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "invalid arguments: " + err.Error()}
		}
		entries := finding.Catalogue()
		if c := strings.TrimSpace(req.Check); c != "" {
			entries = finding.CatalogueForCheck(c)
		}
		return toolOK(map[string]any{"count": len(entries), "entries": entries}), nil

	case "vantage_audit_domain":
		var req struct {
			Domain        string   `json:"domain"`
			Domains       []string `json:"domains"`
			Profile       string   `json:"profile"`
			Checks        []string `json:"checks"`
			SkipChecks    []string `json:"skipChecks"`
			DKIMSelectors []string `json:"dkimSelectors"`
			NoNetwork     bool     `json:"noNetwork"`
			Summary       bool     `json:"summary"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "invalid arguments: " + err.Error()}
		}
		targets := collectMCPTargets(req.Domain, req.Domains)
		return s.runDomainAudit(ctx, targets, req.Profile, req.Checks, req.SkipChecks, nil, req.DKIMSelectors, req.NoNetwork, req.Summary)

	case "vantage_check_email_security":
		var req struct {
			Domain        string   `json:"domain"`
			DKIMSelectors []string `json:"dkimSelectors"`
			NoNetwork     bool     `json:"noNetwork"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "invalid arguments: " + err.Error()}
		}
		return s.runDomainAudit(ctx, collectMCPTargets(req.Domain, nil), "email", nil, nil, nil, req.DKIMSelectors, req.NoNetwork, false)

	case "vantage_check_attack_surface":
		var req struct {
			Domain    string   `json:"domain"`
			Hosts     []string `json:"hosts"`
			NoNetwork bool     `json:"noNetwork"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "invalid arguments: " + err.Error()}
		}
		return s.runDomainAudit(ctx, collectMCPTargets(req.Domain, nil), "surface", nil, nil, req.Hosts, nil, req.NoNetwork, false)

	case "vantage_lookup_record":
		var req struct {
			Domain    string `json:"domain"`
			Check     string `json:"check"`
			NoNetwork bool   `json:"noNetwork"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "invalid arguments: " + err.Error()}
		}
		if strings.TrimSpace(req.Check) == "" {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "check argument is required"}
		}
		return s.runDomainAudit(ctx, collectMCPTargets(req.Domain, nil), "", []string{req.Check}, nil, nil, nil, req.NoNetwork, false)

	case "vantage_crypto_audit":
		var req struct {
			Host             string `json:"host"`
			Port             uint16 `json:"port"`
			Mode             string `json:"mode"`
			StartTLSProtocol string `json:"starttlsProtocol"`
			Policy           string `json:"policy"`
			IncludeCBOM      bool   `json:"includeCBOM"`
		}
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "invalid arguments: " + err.Error()}
		}
		return s.runCryptoAudit(ctx, req.Host, req.Port, req.Mode, req.StartTLSProtocol, req.Policy, req.IncludeCBOM)

	default:
		return nil, &RPCError{Code: ErrCodeMethodNotFound, Message: "unknown tool: " + name}
	}
}

func (s *Server) runDomainAudit(
	ctx context.Context,
	targets []string,
	profileName string,
	checks, skip, hosts, dkimSelectors []string,
	noNetwork, summaryOnly bool,
) (*CallToolResult, *RPCError) {
	if s.opts.Assessor == nil {
		return toolError("assessor is not configured on MCP server"), nil
	}
	if len(targets) == 0 {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "at least one domain is required"}
	}
	if len(targets) > s.opts.MaxTargets {
		return toolError(fmt.Sprintf("target count %d exceeds max-targets limit %d", len(targets), s.opts.MaxTargets)), nil
	}
	for _, t := range targets {
		if err := s.opts.Scope.Check(t); err != nil {
			return toolScopeError(t, err), nil
		}
	}

	var profile audit.Profile
	if profileName != "" {
		parsed, err := audit.ParseProfile(profileName)
		if err != nil {
			return nil, &RPCError{Code: ErrCodeInvalidParams, Message: err.Error()}
		}
		profile = parsed
	}
	res, err := s.opts.Assessor.Assess(ctx, audit.Request{
		Targets: targets,
		Selection: audit.Selection{
			Profile:   profile,
			Only:      checks,
			Skip:      skip,
			NoNetwork: noNetwork || s.opts.NoNetwork,
		},
		Hosts:         hosts,
		DKIMSelectors: dkimSelectors,
	})
	if err != nil {
		return toolError(err.Error()), nil
	}

	env := report.BuildAgentEnvelope(res)
	if summaryOnly {
		env.Findings = nil
	}
	return toolOK(env), nil
}

func (s *Server) runCryptoAudit(
	ctx context.Context,
	rawHost string,
	port uint16,
	mode, startTLSProto, policyName string,
	includeCBOM bool,
) (*CallToolResult, *RPCError) {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: "host is required"}
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		var parsed uint16
		if _, scanErr := fmt.Sscanf(p, "%d", &parsed); scanErr == nil && parsed > 0 {
			port = parsed
		}
	}
	if err := s.opts.Scope.Check(host); err != nil {
		return toolScopeError(host, err), nil
	}
	policy, err := pqc.ParsePolicyProfile(policyName)
	if err != nil {
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: err.Error()}
	}

	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = modeTLS
	}

	req := probe.Request{
		Target: probe.Target{Host: host, Port: port, Protocol: modeTLS, Service: modeTLS},
		Layer:  observation.ServiceLayerTLS,
	}
	switch mode {
	case modeTLS:
		if req.Target.Port == 0 {
			req.Target.Port = 443
		}
	case modeSSH:
		if req.Target.Port == 0 {
			req.Target.Port = 22
		}
		req.Target.Protocol = modeSSH
		req.Target.Service = modeSSH
		req.Layer = observation.ServiceLayerSSH
	case modeStartTLS:
		proto := strings.ToLower(strings.TrimSpace(startTLSProto))
		if proto == "" {
			proto = "smtp"
		}
		req.Target.Protocol = proto
		req.Target.Service = proto
		req.Layer = observation.ServiceLayerStartTLS
		if req.Target.Port == 0 {
			switch proto {
			case "imap":
				req.Target.Port = 143
			case "pop3":
				req.Target.Port = 110
			default:
				req.Target.Port = 25
			}
		}
	default:
		return nil, &RPCError{Code: ErrCodeInvalidParams, Message: fmt.Sprintf("unsupported crypto mode %q (want tls, ssh, or starttls)", mode)}
	}

	obs := s.opts.Prober.Probe(ctx, req)
	targetLabel := fmt.Sprintf("%s:%d", host, req.Target.Port)
	res := finding.NewResult("vantage", s.opts.Version)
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

	env := report.BuildAgentEnvelope(res)
	payload := map[string]any{
		"result": env,
		"crypto": cryptoObs,
	}
	if includeCBOM {
		payload["cbom"] = pqc.BuildCBOM(targetLabel, s.opts.Version, policy, cryptoObs.Primitives, obs.ObservedAt)
	}
	return toolOK(payload), nil
}

func collectMCPTargets(primary string, extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	add(primary)
	for _, d := range extra {
		add(d)
	}
	sort.Strings(out)
	return out
}

func okResp(id json.RawMessage, result any) *Response {
	return &Response{JSONRPC: jsonRPCVersion, ID: id, Result: result}
}

func errResp(id json.RawMessage, code int, msg string) *Response {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &Response{JSONRPC: jsonRPCVersion, ID: id, Error: &RPCError{Code: code, Message: msg}}
}

func mustMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func toolOK(payload any) *CallToolResult {
	b, _ := json.MarshalIndent(payload, "", "  ")
	return &CallToolResult{
		Content:           []ContentBlock{{Type: contentText, Text: string(b)}},
		StructuredContent: payload,
	}
}

func toolError(msg string) *CallToolResult {
	return &CallToolResult{
		Content: []ContentBlock{{Type: contentText, Text: msg}},
		IsError: true,
	}
}

func toolScopeError(target string, err error) *CallToolResult {
	payload := map[string]any{
		"code":    string(finding.ErrCodeOutOfScope),
		"target":  target,
		"message": err.Error(),
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return &CallToolResult{
		Content:           []ContentBlock{{Type: contentText, Text: string(b)}},
		StructuredContent: payload,
		IsError:           true,
	}
}

func jsonResource(uri, mime string, payload any) []map[string]any {
	b, _ := json.MarshalIndent(payload, "", "  ")
	return []map[string]any{
		{"uri": uri, "mimeType": mime, contentText: string(b)},
	}
}

func promptResponse(text string) map[string]any {
	return map[string]any{
		"messages": []map[string]any{
			{
				"role": "user",
				"content": map[string]any{
					skType:      contentText,
					contentText: text,
				},
			},
		},
	}
}

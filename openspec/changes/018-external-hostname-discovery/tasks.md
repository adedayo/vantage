# Tasks

- [x] Prepare v1.8.0: pre-release.sh passes module verification, formatting,
  vet, prose, golangci-lint (zero issues), full race/coverage tests (73.1%),
  six-platform builds and offline smoke tests. Local GoReleaser configuration
  validation is unavailable because the tool is not installed; the unchanged
  release configuration is exercised by the publishing workflow.

- [x] Explain takeover/dangling risk and identify affected hosts before evidence
  in text output; TestTakeoverTextNamesRiskAndAffectedHostBeforeEvidence covers
  all nine rule IDs and quiet mode.

- [x] Separate text Results from grouped Coverage and warnings in
  pkg/report/render.go; TestTextSeparatesResultsFromGroupedCoverage covers
  ordering and deduplication. Hostname-only output preserves its stdout contract.

- [x] Add hostname-only strong-indicator output via --takeover-hosts in
  cmd/takeover_hosts.go, with focused tests in cmd/takeover_hosts_test.go.

- [x] Investigate existing CT fallback, expired-certificate filtering, external
  providers and egress boundaries; record approved strategy in spec.md.
- [x] Implement bounded source union, hostname validation and optional guessing
  in pkg/discovery; TestDiscoveryActiveGenerationAndBudgets covers the ceilings.
- [x] Implement explicit local history and structured coverage in
  pkg/discovery/history.go and pkg/observation/discovery.go.
- [x] Wire CLI, library and egress declarations without changing --enumerate
  in cmd/audit.go and pkg/audit; downstream-selection tests cover the plumbing.
- [x] Add hermetic source, history and downstream-selection tests in
  pkg/discovery, pkg/audit/discovery_test.go and pkg/report/report_test.go.
- [x] Run go build ./..., go test ./..., go vet ./..., gofmt checks and
  go run ./tools/prosecheck. Focused race tests pass for discovery, CT, audit
  and report. The live no-hosts example and partial-result exit are recorded
  in spec.md.

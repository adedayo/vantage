# Spec 018 - External Hostname Discovery

## Status

Implemented. Provider and public-contract choices approved on 2026-10-19.
No zone access or target credentials are required.

## Motivation

Change 017 detects unrelated cloud identities only for names it knows.
A CT-only audit missed a hostname that the explicit-host audit flagged.
Discovery and assessment coverage must therefore be separate facts: an A grade
describes assessed findings, not a complete inventory.

## Requirements

### R1 - Explicit external discovery

`audit --discover` SHALL merge Cert Spotter, historical crt.sh, HackerTarget
host search, caller hosts and previously retained names before running checks.
`--enumerate` SHALL retain its existing CT-only contract. Combining the flags
SHALL NOT execute both discovery pipelines. No new dependency is required.
`--discover` SHALL NOT enable direct-address probes or expand domain scope.
The library SHALL expose the same options as the CLI and use its injected
HTTP client and resolver. `--no-network` plus discovery SHALL be a usage error.

Cert Spotter SHALL follow issuance pagination within a ten-page bound.
Historical crt.sh SHALL not exclude expired issuances. Each source SHALL
have a timeout and response-size bound; failures, partial responses and
provider limits SHALL be recorded independently. Successful sources SHALL
remain usable when another fails. Historical addresses SHALL NOT be dialled:
only names are imported, and current DNS drives assessment.

HackerTarget is a documented no-key baseline, not a complete passive-DNS
inventory. Its host-search free result ceiling SHALL be disclosed. Provider
credentials and further providers are future extensions, not prerequisites.
References: https://hackertarget.com/ip-tools/ and
https://api.certspotter.com/

### R2 - Scope and validation

Names SHALL be lower-cased, deduplicated and validated as DNS hostnames.
Only the target and its descendants SHALL enter the resolver or history.
Wildcard identities, URLs, addresses and suffix lookalikes SHALL be rejected.
Every retained candidate SHALL carry its contributing sources.
Current A, AAAA and CNAME responses SHALL distinguish positive answers,
definitive absence and DNS failures. Records owned by a CNAME target SHALL
not establish the existence of the queried name by themselves.

The default validation bound SHALL be 1,000 names, preserving caller hosts
before deterministic source-name ordering. Omitted candidate counts SHALL
be explicit. Cancellation SHALL stop further work.

### R3 - Optional bounded active discovery

`--discover-active` SHALL require `--discover`. It explicitly permits bounded
DNS guessing, superseding Change 012's prohibition only for this mode.
Passive discovery alone SHALL NOT generate guesses.
The default active candidate budget SHALL be 200, overridable with
`--discover-budget`. Generic service labels, numeric variants and variants
of discovered single-label names SHALL be used, never an organisation-specific
seed. Validation SHALL use the existing rate-limited resolver.

Before accepting guesses, three random labels SHALL be checked. A responding
wildcard or an inconclusive wildcard test SHALL suppress generated candidates,
recording why; passive names remain independently assessable. This conservative
rule avoids inventing assets in rotating wildcard deployments.

### R4 - History

The CLI SHALL retain positively resolving names and provenance in a private,
versioned local JSON file per domain under the user's configuration directory.
Writes SHALL use a unique temporary file and atomic rename. A missing file is
normal; corrupt, unreadable or unwritable history SHALL be reported.
History SHALL be re-resolved each run, never treated as current DNS evidence.
Names that cease resolving SHALL remain available for later reassessment.
Concurrent in-process updates SHALL merge; cross-process writes are last-writer
wins and SHALL be documented. The library SHALL touch no disk unless a history
directory is explicitly supplied.

### R5 - Honest coverage

Schema 1.3 SHALL add a typed discovery observation under a `discovery` result
entry, emitted whenever discovery is requested even if not named in `--checks`.
It SHALL include source states and counts, per-name provenance and DNS status,
validation omissions, active generation limits and history errors.
Partial discovery SHALL have `check_failed` state while preserving usable names.
It SHALL also emit `DISCOVERY_INCOMPLETE` in the existing errors envelope, so
the CLI exits 4 for partial coverage unless a requested findings threshold
requires exit 3.
Discovery SHALL always state that external inventory is best effort.
The grade algorithm SHALL remain unchanged; discovery records and CLI
documentation SHALL explicitly limit the grade to assessed findings.
Discovery-enabled results SHALL also carry `summary.grade_scope` so that
summary-only JSON and NDJSON preserve this qualification.
Existing dangle pair-budget skips SHALL remain visible; discovery does not
silently raise probe budgets or claim complete assessment.

### R6 - Acceptance

Hermetic tests SHALL show that a hostname supplied only by a passive source,
or generated from generic labels, reaches the downstream audit checks without
`--hosts`. Tests SHALL cover union, partial failures, HTTP 429, pagination,
response limits, invalid/out-of-scope names, wildcard suppression, active and
validation ceilings, cancellation, history reload/corruption and injected egress.
Live `glgroup.com` discovery is a diagnostic exercise, not a test that can be
made to pass by hardcoding `research2` or assuming a public dataset contains it.

## Hostname-only output extension

`audit --takeover-hosts` SHALL print sorted, unique hostnames supported by
unsuppressed High-confidence `SURF-TKO-001`, `SURF-TKO-002` or
`SURF-DANGLE-001` findings. It SHALL extract the affected CNAME owner or
`dangle.host` evidence, never substitute the parent finding target, and reject
invalid or out-of-scope host evidence. `--severity` SHALL still apply.
The option SHALL NOT enable checks, discovery or direct-address probing.
It SHALL reject explicit format, summary, fields, findings and catalogue-text
projection flags rather than silently override them.

Stdout SHALL contain only hostnames. Stderr SHALL retain coverage warnings,
failures and a caveat that indicators do not prove claimability and an empty
list does not prove safety. Existing partial-result and findings-threshold
exit semantics SHALL be preserved across the selected checks. Tests in
cmd/takeover_hosts_test.go cover selection, evidence extraction, deduplication,
confidence/suppression, diagnostics, conflicting flags and output failures.

## Human-readable presentation

Default text output SHALL put findings in a Results section before discovery
diagnostics. Coverage and warnings SHALL follow findings, grouped by target
and check, with typed source counts, source failures, candidate limits and
history/wildcard warnings. A source failure represented in both structured
discovery and warning records SHALL appear once. Summary text SHALL retain
coverage explanations. Structured output and exit semantics SHALL not change.
Hostname-only stdout SHALL remain machine-readable; its result count, caveat
and grouped diagnostics SHALL go to stderr after writing the host list.
There is no new exhaustive discovery preset or unbounded mode.
Takeover and dangling-address findings SHALL show a plain-language Risk and
the affected hostname before technical evidence, including in quiet text mode.
Risk wording SHALL distinguish suspected takeover, unverified exposure and
informational availability/reliability observations without asserting proven
claimability. Severity, confidence and structured-output contracts are unchanged.

## Deferred capabilities

API-key providers, embedded Subfinder, scheduling, unbounded crawling and
provider account inventory are not part of this change. History enables repeated
CLI runs; it does not install a scheduler. Additional sources can improve recall,
but no external provider combination guarantees a complete inventory.

## Implementation evidence

`pkg/discovery` implements source union, validation, generic guesses and history.
`TestDiscoveryFeedsDownstreamChecksWithoutExplicitHosts` covers selection;
`TestAddressCheckFindsTrustedForeignCertificateWithoutLeavingScope` covers the
passive and active paths through the public assessor to a High identity finding.
Source, pagination, wildcard, budget, DNS failure, history and rendering tests
cover the other boundaries.

A live run on 2026-10-19 with only `glgroup.com --discover --discover-active
--checks tko,dangle` discovered `research2.glgroup.com` through generic generation
and emitted `SURF-DANGLE-001` at High/High. It validated 263 candidates including
200 generated guesses. It also reported crt.sh HTTP 502, the HackerTarget free
ceiling and the active-generation limit, and exited 4. This is a demonstration
of that run, not a promise of source availability or proof of claimability.

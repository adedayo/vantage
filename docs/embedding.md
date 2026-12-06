# Embedding vantage

vantage is a library first and a command second. The `vantage` binary is an
ordinary consumer of the same interface described here - it holds no private
hooks - so anything the CLI can do, an embedding tool can do.

This document is the contract. Everything in `pkg/audit` not described here
should be treated as internal.

## The interface

```go
type Assessor interface {
	Catalogue(ctx context.Context) (Capabilities, error)
	Assess(ctx context.Context, req Request) (*finding.Result, error)
}
```

Two methods: ask what the library can do, and ask it to do some of that.

```go
import (
	vantage "github.com/adedayo/vantage/pkg"
	"github.com/adedayo/vantage/pkg/audit"
)

resolver := vantage.NewClient(vantage.ConfigFromEnv())

assessor, err := audit.NewAssessor(resolver,
	audit.WithVersion("myapp/1.4.0"),
	audit.WithConcurrency(4, 8),
)
if err != nil {
	return err
}

result, err := assessor.Assess(ctx, audit.Request{
	Targets:   []string{"example.com"},
	Selection: audit.Selection{Profile: audit.ProfileStandard},
})
```

`Assessor` is narrow on purpose. Resolvers, timeouts and concurrency are
constructor-time configuration, not part of the calling surface - and two
methods are trivial to fake, which is what stops a consumer's tests reaching the
network.

### Constructor options

| Option | Purpose |
| --- | --- |
| `WithVersion(v)` | Stamps results with **your** build's version, for provenance |
| `WithHTTPClient(d)` | HTTP egress for checks that fetch a policy file or page body |
| `WithConcurrency(targets, checks)` | Default parallelism; a `Request` may override |
| `WithRangeStore(s)` | Shares downloaded provider ranges across assessments |
| `WithDiscoverySources(s)` | Replaces default hostname sources; custom sources must use authorised egress |

`WithVersion` takes the embedding build's version, not vantage's. A result
stamped with the library version misattributes findings after your own release,
and a consumer comparing two stored results would see no reason for a change
that your code caused.

## Egress is injected, never ambient

The resolver is a required argument to `NewAssessor`, not an option. There is no
package-level default and no fallback: `NewAssessor(nil)` is an error, and a
runner without a resolver refuses to query rather than reaching for an ambient
client.

This is the load-bearing property. An assessor that could invent its own egress
would defeat any scope guard wrapped around it, silently, at the moment it
mattered most.

The same applies to HTTP. If you are enforcing scope, wrap **both** boundaries:

```go
assessor, err := audit.NewAssessor(guardedResolver,
	audit.WithHTTPClient(guardedHTTPClient))
```

Guarding DNS alone still discloses your target list to third parties through the
MTA-STS and subdomain-takeover paths.

`vantage.Doer` is a one-method interface (`Do(*http.Request) (*http.Response, error)`),
so `*http.Client` satisfies it and so does a guard of your own. Use
`vantage.NewHTTPClient` if you want the library's defaults - TLS 1.2 floor, no
redirects, keep-alives disabled.

**No configurable state lives at package level.** Two assessors built under
different authorisations can run concurrently in one process without either
observing the other's targets.

## A nil error does not mean everything succeeded

`Assess` returns a non-nil error only when the run itself could not proceed. A
check that fails is recorded against that check and the rest continue - one
unreachable nameserver must not deny you the other twenty answers.

So a nil error means *the run completed*, not that everything worked. Inspect
`result.Checks` and `result.Errors`.

### Four states, and why they do not reduce to two

Every check settles on exactly one of:

| State | Meaning |
| --- | --- |
| `finding.StateOK` | Ran; the property was present |
| `finding.StateNotFound` | Ran; the property was definitively absent |
| `finding.StateNotChecked` | Did not run - filtered by profile, policy or `NoNetwork` |
| `finding.StateCheckFailed` | Ran but could not reach a conclusion |

The distinction between `not_found` and `check_failed` is the one that matters.
The first is a measurement; the second is the *absence* of one. A consumer that
maps these onto a boolean will report an unmeasured control as a passing
control, which is the single most damaging thing a security tool can do - it
converts an unknown into a reassurance.

If you must map to your own vocabulary, map unknown states to your most
pessimistic value, not your most optimistic one.

## Transport PQC probing and CBOM (`pkg/probe`, `pkg/pqc`)

Embedding consumers can probe transport cryptography through `probe.ServiceProber`
with `Profile.ProbeCrypto: true` (TLS/STARTTLS) or `observation.ServiceLayerSSH`
(non-authenticating RFC 4253 `SSH_MSG_KEXINIT`), then classify observations and
emit CycloneDX 1.6 CBOM documents with `pkg/pqc` and `analyse.ServiceCrypto`.
Scope enforcement remains injected on `Profile.Allow` and `Profile.Dialer`.

### Errors carry codes, not just messages

`result.Errors` holds `finding.CheckError` values with a stable `Code`
(`ErrCodeTimeout`, `ErrCodeResolverUnreachable`, `ErrCodeNotFound`,
`ErrCodeInvalidRecord`, `ErrCodeOutOfScope`, `ErrCodeNetworkDisabled`,
`ErrCodeInternal`) and a `Retryable` hint. Switch on the code; never parse the
message.

Classification tests wrapped sentinels first and message substrings only as a
fallback, so rewording a message cannot change a verdict. The sentinels are
exported from `pkg`:

```go
errors.Is(err, vantage.ErrNotFound)
errors.Is(err, vantage.ErrResolverUnreachable)
errors.Is(err, vantage.ErrNetworkDisabled)
errors.Is(err, vantage.ErrOutOfScope)
errors.Is(err, vantage.ErrInvalidRecord)
```

`ErrOutOfScope` is declared but never returned by vantage itself. It exists so
that a consumer's scope guard and vantage's classifier share one concept, rather
than meeting through a substring match on an error message.

## Shaping a request

```go
type Request struct {
	Targets             []string
	Selection           Selection
	Hosts               []string
	Enumerate           bool
	Discover            bool
	Discovery           discovery.Options
	ExpectJurisdictions []string
	Concurrency         int
	CheckConcurrency    int
	Observer            func(Progress)
}
```

Everything that shapes an assessment lives in the request, so two concurrent
requests under different scopes cannot interfere.

`Selection` chooses checks: a `Profile` (`quick`, `standard`, `email`,
`surface`, `deep`), then `Only` to replace its membership, then `Skip`, which is
applied last and always wins. `NoNetwork` excludes anything needing egress
beyond DNS. An unknown name in `Only` or `Skip` is an error rather than a silent
no-op - a caller who misspells a check name would otherwise believe they had
assessed something they had not.

`Hosts` are additional names to examine for subdomain takeover. No names are
guessed unless active discovery is separately enabled.

`Enumerate` discovers further hosts from Certificate Transparency. It is opt-in
because it queries a third party.

`Discover` enables multi-source external discovery before checks. It combines
Cert Spotter, historical crt.sh and HackerTarget host search; `Enumerate` remains
CT-only and is superseded when both are set. `Discovery` is a
`discovery.Options` from `pkg/discovery`: `Active` permits generic DNS guesses,
`Budget` bounds generated candidates (default 200), `MaxHosts` bounds validation
(default 1,000), and `HistoryDir` opts into local history. The library does not
access discovery history unless that directory is explicitly supplied. No
zone access is assumed, and discovery does not enable `dangle`.

`Capabilities.DiscoveryEgress` declares this pre-check pipeline separately from
check membership. Every HTTP request, including CT pagination, uses
`WithHTTPClient`; validation uses the supplied resolver. Declare consent for
`api.certspotter.com`, `crt.sh` and `api.hackertarget.com` as appropriate. Custom
sources supplied through `WithDiscoverySources` are responsible for preserving
the same transport boundaries.

Schema 1.3 adds `Observation.Discovery` (`observation.Discovery`). A `discovery`
check-result entry appears whenever discovery is enabled, even if it is not in
the check registry or selected checks: it describes a prerequisite, not a
finding-producing check. Inspect its source states, host statuses, limits and
warnings. Partial discovery uses `check_failed` while still assessing usable
names and adds `ErrCodeDiscoveryIncomplete` (`DISCOVERY_INCOMPLETE`) to
`result.Errors`. This uses the existing CLI partial-result exit code 4, unless
`--fail-on` takes precedence. Neither `ok` nor an A grade means a complete external inventory.
`NoNetwork` and discovery are incompatible. Existing direct-address budgets
remain independent.
Discovery-enabled runs add `summary.grade_scope` to qualify the grade in
summary-only structured output as well.

`ExpectJurisdictions` takes ISO 3166-1 alpha-2 codes. Empty means no expectation
was stated, and the jurisdiction rule is then **not evaluated** rather than
evaluated against a default. A default here would invent an operator policy
nobody declared.

## Progress

Set `Request.Observer` to receive structured events. It is called from multiple
goroutines and must be safe for concurrent use.

```go
type Progress struct {
	Phase                     Phase   // target-started, check-completed, target-completed
	Target                    string
	Check                     string        // check-completed only
	State                     finding.State // check-completed only
	TargetsDone, TargetsTotal int
	ChecksDone, ChecksTotal   int
}
```

Switch on `Phase` and ignore phases you do not handle, so new phases are
additive.

`State` travels with the event so a consumer can show live coverage without
waiting for the run to end. Collapsing progress into a percentage throws away
the only part a person watching actually needs: the difference between "this
check finished and found nothing" and "this check finished and could not run".

`ChecksDone`/`ChecksTotal` are meaningful only within the current target, since
targets run concurrently.

## Building against the catalogue, not a hard-coded list

```go
caps, err := assessor.Catalogue(ctx)
```

`Catalogue` makes no network queries. That is deliberate: an operator deciding
whether to authorise a run at all should not have to permit egress in order to
read what the run would do.

```go
type Capabilities struct {
	Version             string
	SchemaVersion       string
	GradeVersion        string
	Checks              []CheckCapability   // each with its full finding catalogue
	Profiles            []ProfileCapability
	ThirdPartyEndpoints []string
}
```

**If you map vantage's finding identifiers onto your own model, derive the
mapping from `Catalogue` and fail loudly on an unknown identifier.** A mapping
assembled by hand drifts the moment a check is added upstream: the new finding
arrives at run time with nowhere to go and is silently dropped, so your model
quietly stops covering something the library now detects. Each
`CheckCapability` carries the complete `[]finding.Entry` for its check, so the
gap is detectable without a second lookup.

`GradeVersion` identifies the grading algorithm. Grades produced under different
versions must never be compared as though equivalent - trend lines built across
a version change are fiction.

### Reviewing egress before running

Every check declares an `EgressProfile`:

```go
type EgressProfile struct {
	Resolver          bool                // configured DNS resolvers
	TargetNameservers bool                // the target's own nameservers, directly
	TargetHTTPS       bool                // HTTPS to the target
	ThirdParty        []ThirdPartyService // named external services
	Intrusive         bool                // more than a passive observer would do
	Offline           bool                // no egress at all
}
```

The profile is declared alongside the check and the human-readable blast radius
is generated from it, so a check cannot describe itself as touching less than it
does. `Capabilities.ThirdPartyEndpoints` names every host the library may
contact besides your targets.

A deployment policy should be expressed over these classes rather than over
check names. Naming checks in configuration means a newly added intrusive check
runs by default; filtering on declared egress means it is excluded until
somebody consents to what it does.

## Probing declared services

Service probes are exposed separately from DNS assessment through
`probe.Prober`. A request must name its target and protocol layer; a TCP result
is never promoted to TLS or HTTP evidence.

```go
prober := probe.ServiceProber{Profile: probe.Profile{
	Name:           "declared-services",
	MaxConcurrency: 4,
	MaxProbes:      20,
	Allow: func(target probe.Target) error {
		return scope.Allow(target.Host, target.Port)
	},
}}

observations := prober.ProbeMany(ctx, []probe.Request{
	{Target: probe.Target{Host: "mail.example.com", Port: 443, Protocol: "https"},
		Layer: observation.ServiceLayerTLS},
})
```

The scope guard runs before the dialer or HTTP client. A denied target produces
an `unknown` observation and zero network requests. The profile also bounds
parallelism and total probes; cancelled, denied and over-budget requests never
read as `not_responding`.

### Common and non-standard services

`probe.CommonServices()` returns curated TCP-oriented declarations for likely
useful services, including web, mail, database, remote-access and infrastructure
ports. `probe.RequestsForProfile(host, probe.DiscoveryMostCommon)` provides the
fast recurring sweep, while `probe.DiscoveryExtended` adds the broader
high-impact set. `probe.RankedServices(n)` remains available when a caller
needs an exact bound. The catalogue is metadata only and does not scan
anything. Select declarations authorised for the target, then convert them to
requests:

```go
requests, err := probe.RequestsForProfile("example.com", probe.DiscoveryMostCommon)
```

For attack-surface discovery, where the service is not known in advance, use
`probe.RankedRequests(host, n)` for a discovered and authorised host. This is a
bounded candidate pass: start with the highest-priority services, retain the
service name in each resulting observation, and expand the limit only under an
operator-approved policy. It does not discover arbitrary hostnames, CIDRs or
ports by itself.

Operator-specific ports use `probe.CustomService`:

```go
internalHTTPS, err := probe.CustomService(
	"internal-dashboard", 9443, "tcp", "https",
	observation.ServiceLayerHTTP, "Operator-specific HTTPS service",
)
```

The catalogue does not attempt to reproduce an external scanner's ranking
database. It provides a reviewable starting point while leaving target choice,
scope and request budgets with the embedding consumer.

## Sharing downloaded reference data

Provider address ranges are several megabytes and change slowly. `WithRangeStore`
lets assessments share them:

```go
type RangeStore interface {
	Get(ctx context.Context, url string) (data []byte, at time.Time, ok bool)
	Put(ctx context.Context, url string, data []byte, at time.Time) error
}
```

`Get` returns the content **and when it was obtained**, at any age. Freshness is
the caller's judgement, not the store's - for attribution, stale beats absent:
last week's ranges still name the right operator, whereas returning nothing
would silently retract findings that were correct yesterday. When a fetch fails
and cached data exists, vantage uses the cached data and discloses its age.

There is no package-level cache, and this is not an oversight. A process-wide
memo would let one assessment serve another the results of a third-party
endpoint the second was never authorised to contact - a consent leak no
downstream guard could detect.

## Results

`*finding.Result` is structured data only: no rendering, no formatting. Use
`pkg/report` if you want vantage's renderers, or read the fields directly.

```go
type Result struct {
	SchemaVersion string
	Tool          ToolInfo
	StartedAt     time.Time
	FinishedAt    time.Time
	Resolvers     []string      // which resolvers answered
	Targets       []string
	Summary       Summary
	Findings      []Finding
	Checks        []CheckResult // per-check state - read this
	Errors        []CheckError  // per-check failures - and this
}
```

Call `Finalise()` before rendering or persisting. It sorts findings
deterministically, so two runs against an unchanged domain produce identical
output and a diff shows only genuine change.

Findings carry `Evidence`, and every catalogue entry carries `Remediation` and
`References`. A finding a user cannot verify is a finding they must take on
trust, so evidence is not optional decoration.

**The catalogue is advisory.** Entries describe what to do when something is
*not* right; there is no entry meaning "this control is correctly configured".
Compliance is therefore assessed silence: a check in state `ok` or `not_found`
that raised no findings. Do not look for a positive signal that does not exist -
and do not infer compliance from silence you have not confirmed was *assessed*,
which is why `not_checked` and `check_failed` must stay distinct in your store.

### Structured observations

`CheckResult.Observation` carries the facts a check gathered, as data. Records
render the same facts for a human; this is the contract for a consumer.

```go
type Observation struct {
	Network *observation.Network // provider, region, jurisdiction, provenance
	CT      *observation.CT      // names Certificate Transparency disclosed
	Email   *observation.Email   // SPF, DKIM, DMARC and the adjacent records
}
```

Read these rather than parsing rendered prose. Prose that is later reworded
yields no match, and a consumer built on it then reports "nothing observed"
instead of "I could not read this" - silence in the reassuring direction, which
is the failure mode worth designing out.

`observation.Email` exists so that a consumer computing its own severity has
the tags to compute it from: `DMARC.Policy`, `.Percent`, `.SubdomainPolicy`,
`.AlignmentSPF`, `.AlignmentDKIM`; `SPF.AllMechanism` and `.Lookups`. Two
helpers make the judgements that are easy to get wrong:

- `DMARC.Enforcing()` is false for `p=reject; pct=40`. A policy applied to part
  of the mail is partial enforcement, and reporting it as enforcement tells a
  reader a spoofing route is closed when it is open three times in five.
- `DKIM.Conclusive()` is false when selectors were probed and none answered.
  Selectors cannot be enumerated from DNS, so a miss across the common list
  establishes nothing. Supply `Request.DKIMSelectors` and the absence becomes
  an answer.

`Presence` is three-valued for the same reason `State` is four-valued: a
control that is absent is a decision somebody made, and one we could not look
for is a gap in the evidence. Vantage emits `published` and `absent`; supply
`undetermined` yourself for a check that failed, since only you know which
checks you asked for.

## Cancellation

Both methods take a `context.Context` and honour cancellation. A cancelled run
returns whatever was completed alongside the context error. Record that as an
abandoned assessment, not as a completed one - an interrupted scan that reads as
a clean bill of health is worse than no scan.

## Versioning

`pkg/audit`, `pkg/finding` and `pkg` follow semantic versioning. Finding
identifiers are permanent: once published, an ID is never reassigned or
redefined. New identifiers may appear in a minor release, which is precisely why
a mapping should be derived from `Catalogue` and validated in your CI rather
than maintained by hand.

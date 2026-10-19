# Spec 017 - Dangling Cloud Address Detection

## Specification ID
`017-dangling-cloud-addresses`

## Status
`Implemented`

## Summary

Detect address records that point at cloud addresses the domain owner no longer
holds, from outside, with no cloud credentials and no owner inventory. An opt-in
check selects the in-scope names whose A/AAAA records resolve directly into a
known provider range, asks each address who it is by completing a TLS handshake
with the hostname as SNI, and compares the identity presented with the audited
domain. Plain-HTTP behaviour and the `Server` header are recorded as supporting
evidence, never as the verdict.

Depends on `012` (host selection, wildcard detection, network attribution),
`015` (structured observations), `016` (the bounded probe package and its
service-observation vocabulary) and, for its drift behaviour only, `013`.

## Motivation

The takeover check follows CNAME chains and nothing else. `assessAlias` returns
`false` for a host with no alias, so a name published as a bare A record is
never assessed for takeover at all. That misses a well-documented class: an
organisation releases a cloud address (terminates an instance, releases an
elastic or static IP) and forgets the record that pointed at it. The provider
returns the address to its pool and eventually assigns it to another tenant,
who then serves content, and can obtain certificates by HTTP validation, under
the organisation's name.

Network attribution already establishes half of this. `netattr.Set.Lookup`
knows that an address sits in a provider's published range, and `SURF-NET-001`
reports it as an inventory observation. What attribution cannot say is whether
the address is still the owner's. A range file describes the provider, not the
tenant.

Spec `012` reserved `SURF-TKO-006` ("A/AAAA pointing into unallocated cloud
space") for this exposure, and the roadmap records why it was not implemented:
the published range files do not say which addresses are allocated. That framing
asks a question the outside cannot answer. The question the outside *can* answer
is narrower and more useful: when a client connects to this address and asks
for this name, does the server present an identity consistent with the owner?
Any browser receives that answer. Asking it deliberately, and comparing the
result with the audited domain, turns an attribution into evidence.

Two properties make the outside-in answer worth having despite its limits.
First, a certificate that chains to a public root and names only another
organisation's domains is strong evidence: somebody else obtained it and
installed it at the address the owner's name publishes. Second, the answer is
cheap: one handshake and one plain-HTTP request per address, with no
enumeration, no credentials and no claim on any resource.

The limits are equally specific and are stated as requirements below. The check
can establish inconsistency, never ownership. A hostile tenant can present a
self-signed certificate naming the owner's host, and nothing visible from
outside distinguishes that from the owner's own misconfiguration. The absence of
a finding is therefore not a statement that the address is the owner's.

Inside-out reconciliation, comparing published records with the owner's own
cloud inventory, answers the ownership question directly and is the stronger
control. It needs credentials and is out of scope here; it is listed under
future work.

## Requirements

### R1 - Opt-in, manual invocation

The capability SHALL be a registered check named `dangle`, raising IDs
`SURF-DANGLE-*` (the catalogue invariant requires the ID segment to match the
check name).

It SHALL run only when the caller explicitly enables it. It SHALL NOT be a
member of any profile, and the `deep` profile, which today resolves to every
registered check, SHALL exclude it. `Description` SHALL gain an `OptIn` field
so that the exclusion is declared data rather than a special case in
`Selection.Resolve`, and so that the capability manifest can tell a consumer the
check exists but must be requested.

CLI:

```
vantage audit example.com --probe-addresses --hosts www.example.com,api.example.com
vantage audit example.com --probe-addresses --enumerate
vantage audit example.com --checks dangle
```

- `--probe-addresses` adds `dangle` to whatever the profile or `--checks`
  resolved to. Naming the check in `--checks` is an equally explicit act and
  has the same effect.
- `--skip-checks dangle` still wins, because `Skip` is applied last.
- An explicit request for `dangle`, through `--probe-addresses`, `--checks
  dangle` or `Request.ProbeAddresses`, with `--no-network` SHALL return a usage
  error. It SHALL NOT be silently dropped. `--skip-checks dangle` wins over
  `--probe-addresses` when networking is enabled.
- `--probe-address-budget <n>` overrides the pair budget in R6. Zero means
  default.

The deep profile SHALL exclude every check whose description has `OptIn: true`.
Explicitly naming an opt-in check in `--checks` or enabling it through its
dedicated request option remains permitted. The opt-in marker SHALL be
available in the capability manifest.

Library:

```go
assessor, err := audit.NewAssessor(resolver,
    audit.WithHTTPClient(guardedClient),
    audit.WithDialer(guardedDialer),   // new, see R5
    audit.WithRangeStore(store),
)
res, err := assessor.Assess(ctx, audit.Request{
    Targets:            []string{"example.com"},
    Hosts:              []string{"www.example.com"},
    ProbeAddresses:     true,          // new
    ProbeAddressBudget: 0,             // new; zero means default
})
```

`Request.ProbeAddresses` follows the precedent of `Request.Enumerate` and
`Request.Pivot`: an opt-in that changes what the run touches lives on the
request, not in ambient configuration.

There SHALL be no scheduling, retry loop, background refresh or automation in
the library or the CLI. Each run is one bounded, caller-initiated assessment.

### R2 - Candidate selection

Candidates SHALL be drawn from exactly the names the takeover check assesses:
the apex, the caller's hosts filtered through `hostsWithin`, and, when
`Enumerate` is on, the names Certificate Transparency disclosed (already merged
into `Target.Hosts` by the runner before checks run). Nothing SHALL be guessed.
Mail exchanger and nameserver names, which `net` adds through `estateHosts`,
SHALL NOT be added; their identity on port 443 is not what they serve.

A name SHALL be a candidate only when:

1. it has no CNAME. A name with an alias belongs to the takeover check, which
   keeps the two checks disjoint by construction rather than by deduplication;
2. its A or AAAA query returned addresses in the answer section owned by the
   name itself; and
3. at least one of those addresses is attributed to a provider by
   `netattr.Set.Lookup`. Special-purpose addresses are never candidates.

A/AAAA lookups SHALL distinguish definitive absence from lookup failure.
Names with failed or inconclusive lookups SHALL be retained as unknown
coverage, not treated as names without provider addresses. If other pairs are
probed, the check may finish `ok` but SHALL include a warning naming unresolved
names. If no pair is probed and any candidate lookup is inconclusive, the check
SHALL be `check_failed`, not `not_found`.

The apex source is `apex`; a caller-supplied name is `host`; a name learned only
from Certificate Transparency is `ct`. If a name is both supplied and
enumerated, `host` takes precedence. The runner SHALL retain this provenance
when merging CT names.

Each candidate address SHALL carry a provider class, because the reassignment
threat applies to some address space and not to others:

| Class | Meaning | Providers today |
|---|---|---|
| `dedicated` | Assignable to one tenant at a time; can be released and reassigned | AWS `EC2`, Google Cloud `cloud.json` |
| `shared-edge` | Shared anycast or CDN edge; never the tenant's to release | Cloudflare, Fastly, AWS `CLOUDFRONT` |
| `provider-service` | The provider's own service endpoints | AWS entries listed only as `AMAZON` |

This requires `parseAWS` to retain the `service` field it currently discards
(additively: `ProviderRange.Service`, `Attribution.Service`). AWS lists a prefix
once per service and lists every prefix under `AMAZON`, so the class SHALL be
derived from every matching entry rather than from the most specific one alone:
`shared-edge` if any match is `CLOUDFRONT`, otherwise `dedicated` if any match
is `EC2`, otherwise `provider-service`.

Azure is not attributed today (see the roadmap's network-attribution notes), so
Azure addresses are never candidates. This is a coverage gap and SHALL be
disclosed as one in the check's records, not left implicit.

When some provider sources failed to load, the failed sources SHALL be named in
a `warning:` record and in the observation, exactly as `net` does, because an
address in an unloaded provider's range reads as not-a-candidate and the check
would otherwise report silence as safety.

### R3 - TLS identity probe

For each candidate pair (name, address), the check SHALL connect to the address
literal on TCP 443 and perform one TLS handshake with SNI set to the name
(lower case, no trailing dot).

- The address SHALL be dialled as a literal. The probe SHALL NOT resolve the
  name again, which removes any window in which a different answer could be
  substituted between selection and contact.
- The handshake SHALL complete without hostname verification, so that a
  certificate for another name is captured as evidence instead of being lost
  as a handshake error. Today `probe.TLS` verifies during the handshake and
  records only `Evidence.Error`; this capability needs an identity mode (for
  example a `TLSOptions` field) that sets `InsecureSkipVerify` and captures the
  peer certificates through `VerifyConnection`.
- Chain validity SHALL then be evaluated separately with `x509.Verify` against
  the configured root pool (system roots by default; `TLSConfig.RootCAs` when
  injected) at the probe's clock time, with no `DNSName`. The outcome SHALL be
  recorded as valid, or as a reason class: `expired`, `not_yet_valid`,
  `unknown_authority`, `other`.
- Hostname coverage SHALL be evaluated with `x509.Certificate.VerifyHostname`,
  which implements RFC 6125 section 6.4.3 as this spec requires: subject
  alternative name `dNSName` entries only; a wildcard only as the complete
  left-most label; a wildcard matches exactly one label, so `*.example.com`
  covers `www.example.com` but neither `example.com` nor `a.b.example.com`;
  comparison is case-insensitive on A-labels. The subject common name is
  recorded but not used for matching, consistent with `crypto/x509`.
- The probe SHALL send nothing after the handshake, close with `close_notify`,
  and retain no certificate bytes.
- The TLS 1.2 floor in `NewHTTPClient` and `probe.TLS` SHALL remain. A failed
  handshake, including one caused by a server offering only older versions,
  SHALL be `unknown` and SHALL NOT by itself contribute to a verdict. A
  definitive TCP refusal is `not_responding`. A completed handshake with no
  peer certificate is a responding service with no certificate identity.

Recorded per pair: SNI; TLS state (`responding`, `not_responding`, `unknown`, per
`016` R3); subject alternative names (normalised, sorted, bounded, R7); total
name count; subject; issuer; validity window; chain outcome; whether the
certificate covers the name; SHA-256 leaf fingerprint.

### R4 - Plain-HTTP supporting evidence

For each candidate pair, the check SHALL also make one plain-HTTP request to the
address literal on TCP 80: `GET /` with `Host` set to the name, `User-Agent:
vantage`, no authentication, redirects refused.

- Only the status line and headers SHALL be retained. The body SHALL be
  discarded after at most 4KB has been read, so the connection closes cleanly.
  The generic service-probe body limit SHALL remain unchanged for existing
  callers; this check SHALL request the 4KB limit explicitly.
- Recorded: HTTP state, status code, `Server` (bounded), `Location` (bounded).
- `probe.HTTP` builds its URL from `Target.Host` and has no separate `Host`
  header; this capability needs one (additively, for example
  `HTTPOptions.HostHeader`), with the connection made to the address literal.
- A `Location` value SHALL never be followed, resolved or probed. It is data.

The `Server` header SHALL NOT decide any verdict except the load-balancer
hygiene rule in R8, and there only by exact match against declared data.

### R5 - Scope enforcement at the dial boundary

Every connection SHALL pass through two guards, both before any packet leaves:

1. **The library's own guard.** The check SHALL build a `probe.Profile` whose
   `Allow` permits exactly the (address, port) pairs in this run's candidate
   set, with port 443 or 80. Anything else returns `unknown` with `scope
   denied`, which `ServiceProber.Probe` already implements. A certificate name,
   a `Location` header or any other value read from a probed server can never
   enter the candidate set.
2. **The consumer's guard.** `NewAssessor` SHALL gain `WithDialer(probe.Dialer)`.
   Both probes SHALL use it: TLS directly, and HTTP through a client built by
   `NewHTTPClient` with the injected dialer as its dial function (a new
   `HTTPOptions` field), so that `NewHTTPClient` remains the only place the
   library constructs a client. Nil means a default `net.Dialer`. This
   consumer guard supplements the library's exact-pair guard. The address
   check SHALL NOT use the general injected HTTP `Doer` for address-literal
   requests; its egress boundary is `WithDialer`.

`WithRootCAs(*x509.CertPool)` SHALL be added for identity-probe chain
verification. Nil means system roots. The check SHALL never disable chain
evaluation; the TLS probe only defers it until after capturing the peer
certificate.

The second point needs stating because it is the one place this capability
departs from existing checks. Every HTTP request the library makes today goes
through the `Doer`, and an embedding consumer's scope guard is keyed on the URL
host. These probes connect to an address and present a name, and a guard that
sees only a URL cannot enforce "this address, because an in-scope name resolved
to it". The dialer can. A consumer that has not supplied a guarded dialer is
told so by the egress declaration below rather than discovering it in traffic
logs.

The check SHALL declare:

```go
Egress: EgressProfile{
    Resolver:        true,
    TargetAddresses: true, // new: direct TCP 80/443 to addresses in-scope names resolve to
    ThirdParty: []ThirdPartyService{
        ServiceAWSRanges, ServiceGCPRanges,
        ServiceCloudflareRanges, ServiceFastlyRanges,
    },
    Intrusive: true,
}
```

`TargetAddresses` is new and SHALL be reflected in `Networks()`,
`RequiresNetwork()`, `Declared()` and `Describe()` ("direct connections to
resolved addresses (TCP 80, 443)"). `Intrusive` is set because, when an address
has been reassigned, the server that answers belongs to an unknown third party.
The probe sends that party what any client visiting the name would send, but a
reasonable operator would want to know before it happens. No new
`ThirdPartyService` is declared: the probes contact addresses the target's own
names publish, not a service vantage chose.

The range data comes from `Cache.Ranges()`, so a run that also includes `net`
downloads each publication once.

### R6 - Timeouts, concurrency and budget

- Per-probe timeout: `probe.DefaultTimeout` (5 seconds), covering dial,
  handshake and response headers.
- Concurrency: at most `probe.DefaultMaxConcurrency` (8) individual network
  probes in flight per target, through `ServiceProber.ProbeMany`. TLS and HTTP
  batches run sequentially, so the total remains bounded by 8. Per-target
  check concurrency in the runner is unchanged.
- Budget: at most 64 candidate pairs per target (128 probes), overridable by
  `ProbeAddressBudget`. A pair consumes two probes, one TLS and one HTTP.
  Pairs beyond the budget SHALL be recorded as not probed, with a `warning:`
  record giving the count, and SHALL NOT appear as assessed. The check SHALL
  configure `ServiceProber.MaxProbes` to twice the pair budget; the generic
  default probe budget SHALL not truncate these batches.
- At most 8 addresses per name SHALL be probed. A name answering with more is
  almost certainly a shared edge, and the remainder SHALL be recorded as not
  probed rather than dropped silently.
- `provider-service` addresses SHALL be retained in the observation but not
  contacted. Their records SHALL state that probing was skipped by class.
- Cancellation SHALL stop new probes and record the remainder as `unknown`,
  which `ProbeMany` already does.

Ordering SHALL be deterministic (names sorted, then addresses), so that which
pairs fall outside the budget does not vary between runs.

### R7 - Probed content is untrusted

Everything read from a probed server is data supplied by a party who may be
hostile.

- Certificate names: at most 100 retained, each at most 253 bytes; the full
  count is recorded separately. Subject and issuer: at most 256 bytes each.
  `Server`: at most 128 bytes. `Location`: at most 2048 bytes.
- Non-printable characters SHALL be stripped from every retained string before
  it enters a record or a finding, because certificate fields and headers can
  carry terminal escape sequences and the default output format is text.
- No value read from a server SHALL become a probe target, a host, a pivot
  seed or a CT query. Certificate co-tenancy pivoting remains `ct`'s, opt-in
  through `--pivot`, and draws on the logs, not on what a probed server
  claimed.
- Catalogue strings and rendered records SHALL contain no em dashes
  (`tools/prosecheck` enforces this for Go string literals).

### R8 - Verdicts and findings

**Related names.** A certificate name or redirect host is *related* when, after
removing a leading `*.`, it equals or falls under the audited domain or any
other target in the same request. Names under any other domain are *unrelated*.

Verdicts SHALL be reached per pair and reported per name: one finding per name
per rule, with every affected address, its provider, region and prefix retained
as evidence, together with how many of the name's addresses were affected. This
is the grouping `SURF-NET-001` already uses. A name with one foreign address
among three still raises the finding, because one client in three reaches the
foreign server.

| ID | Condition | Severity | Confidence |
|---|---|---|---|
| `SURF-DANGLE-001` | `dedicated` address presents a trusted certificate with one or more DNS SANs, all unrelated | High | High |
| `SURF-DANGLE-002` | `dedicated` address presents an untrusted certificate with one or more DNS SANs, all unrelated, or refuses TLS and redirects HTTP to an unrelated host | Medium | Medium for certificate; Low for redirect |
| `SURF-DANGLE-004` | Address record pinned to a recognised provider load-balancer address, which the provider rotates | Info | Medium |
| `SURF-DANGLE-005` | `dedicated` address refuses connections on both 443 and 80 | Info | Low |

**`SURF-DANGLE-001`.** A trusted certificate for only unrelated names is strong
evidence of inconsistent identity, not proof of address reassignment, so this
finding is High rather than Critical. Remediation: remove or correct the record
now, then establish when the address was released and whether anything relied on
the name since (cookies scoped to the parent domain, OAuth redirect URIs,
allowlists).

**`SURF-DANGLE-002`.** "Inconsistent" SHALL mean one of these, and nothing else:

- (a) a completed TLS handshake presents a certificate that fails chain
  validation and has one or more DNS SANs, all unrelated: reported at Medium
  confidence, since the server asserts another identity even if no CA vouched
  for it; or
- (b) TLS is definitively refused and plain HTTP answers with a redirect whose
  `Location` is an absolute URL with an unrelated host: reported at Low
  confidence, because owners do legitimately redirect names to services
  hosted elsewhere.

A TLS timeout, cancellation, scope denial, protocol error, or other failed
handshake is inconclusive and SHALL NOT satisfy either rule. A certificate
without DNS SAN names SHALL not be treated as naming only unrelated domains.

Status codes, bodies, page titles and `Server` values SHALL NOT be used to judge
consistency. Each would need a model of what the owner's content looks like,
and a heuristic that cannot be stated as a test cannot be held to one.

**`SURF-DANGLE-004`.** Recognised only by an exact prefix match of the
`Server` header against an embedded, versioned list carrying a citation per
entry, in the manner of `pkg/takeover/fingerprints.json`. The initial entry is
`awselb/`, emitted by AWS Application and Classic Load Balancers on responses
they generate themselves (redirect and fixed-response rules, their own errors).
Neither offers a static address, so a record pinned to one is wrong by
construction and will dangle when the address rotates; the correct form is an
alias record at the apex or a CNAME below it. Network Load Balancers can hold
static addresses and emit no HTTP banner, so they never match.

Recognition is opportunistic and SHALL be documented as such: a load balancer
that forwards the backend's `Server` header is invisible, so absence of `004`
says nothing. Reverse DNS SHALL NOT be used, because the generic per-address
names providers publish do not distinguish load-balancer addresses from
instance addresses, and the AWS range file has no load-balancer service either.
This is why the rule is Info.

**`SURF-DANGLE-005`.** Two definitive refusals at a `dedicated` address
published by the owner's name. Released-and-not-yet-reassigned looks exactly
like this, and so does a stopped instance behind a strict firewall, hence Info
and Low. A timeout is not a refusal and SHALL NOT contribute (`016` R3:
`unknown` is never converted into `not_responding`).

**Precedence per pair** (for `dedicated` addresses): a trusted certificate that
covers the name suppresses `001` and `002`; otherwise `001`, then `002`, then
`005`. `004` is independent of the identity outcome and can accompany any of
them, or none. `shared-edge` addresses are observation-only in this version.
`provider-service` addresses are observed and raise nothing.

**Not a finding:**

- The certificate chains and covers the name. Covering without chaining (a
  self-signed certificate for the right name, an expired one) is also not a
  dangling-address finding: it is TLS hygiene, and it is also exactly what a
  hostile tenant would present to evade this check. It SHALL be recorded in the
  observation, never treated as proof of ownership.
- A certificate that names related domains but does not cover this name, such
  as a certificate for `other.example.com` at `www.example.com`. That is the
  owner's misconfiguration, not a foreign identity.
- The address is outside every loaded provider range, or is special-purpose.
- The probe could not run or could not conclude (R9).

**Wildcard interaction.** The check SHALL reuse `probeWildcard` (answers are
shared through the cache). When the zone has a wildcard address record and a
candidate's address set equals the wildcard's, the finding SHALL be demoted to
Low confidence with `dangle.wildcard_zone` evidence and the same caveat
`withWildcardCaveat` applies to takeover findings: the record may have been
synthesised rather than published. The wildcard's own answer SHALL NOT be probed
under an invented label, which would be probing a name nobody published.

**Interaction with takeover.** Because R2 excludes every aliased name, a name is
assessed by `tko` or by `dangle`, never both, and no cross-check deduplication is
needed inside vantage. Every finding SHALL carry `dangle.host` and
`dangle.address` evidence keys so that a consumer can group by host. Trawl groups
`SURF-TKO-*` under its `subdomain-takeover` deduplication group, and
`SURF-DANGLE-001` and `002` are intended for the same group; `004` and `005` are
hygiene and inventory. `SURF-NET-001` continues to fire independently: provider
attribution and identity are different facts about the same host.

`SURF-TKO-006` remains unassigned and is retired by this spec rather than
reused. It was never published in the catalogue, but its definition (unallocated
space) differs from what `dangle` establishes (presented identity), and the
check segment rule would place it under the wrong check.

### R9 - Coverage states

The check SHALL use the four-state model and SHALL never report an unassessed
address as passing.

| State | When |
|---|---|
| `ok` | At least one pair produced conclusive evidence; inconclusive pairs remain `unknown` and are warnings |
| `not_found` | All candidate-name DNS lookups completed, all provider sources loaded, and no candidate address exists |
| `not_checked` | The check was not selected, so it is absent from the result; explicit selection with `--no-network` is an error |
| `check_failed` | Every provider source failed; or no pair produced conclusive evidence; or no candidate exists but DNS or range-source coverage is incomplete |

`check_failed` SHALL retain the records of what was tried, as `axfr` does, so a
blocked network can be told from a broken tool. Under `ok`, pairs that did not
conclude SHALL appear as `warning:` records and as `unknown` in the observation.
Partial DNS, range-source or stale-source coverage SHALL appear in warning
records and the structured observation. Partial coverage does not prevent an
`ok` result when at least one pair was conclusively assessed.

### R10 - Structured observation

`finding.Observation` SHALL gain an `Addresses` field, omitted when absent, per
`015`:

```go
type AddressProbe struct {
    Host     string              `json:"host"`
    Source   string              `json:"source"` // apex, host, ct
    Address  netip.Addr          `json:"address"`
    Provider string              `json:"provider"`
    Service  string              `json:"service,omitempty"`
    Class    string              `json:"class"` // dedicated, shared-edge, provider-service
    Region   string              `json:"region,omitempty"`
    Prefix   netip.Prefix        `json:"prefix"`
    TLS      *ServiceObservation `json:"tls,omitempty"`
    HTTP     *ServiceObservation `json:"http,omitempty"`
    Probed   bool                `json:"probed"`
    Skipped  string              `json:"skipped,omitempty"` // budget, per-name cap, or provider-service class
    Wildcard bool                `json:"wildcard,omitempty"` // address set matches the zone wildcard answer
}

type Addresses struct {
    Domain            string                     `json:"domain"`
    Related           []string                   `json:"related,omitempty"`
    WildcardAddresses []netip.Addr               `json:"wildcard_addresses,omitempty"`
    Probes            []AddressProbe             `json:"probes,omitempty"`
    WildcardPresent   bool                       `json:"wildcard_present"`
    FailedSources     []string                   `json:"failed_sources,omitempty"`
    StaleSources      []string                   `json:"stale_sources,omitempty"`
    DNSFailures       []string                   `json:"dns_failures,omitempty"`
    Provenance        []netattr.SourceProvenance `json:"provenance,omitempty"`
}
```

The TLS and HTTP results SHALL reuse `016`'s `ServiceObservation` rather than
define a parallel vocabulary. `ServiceEvidence` SHALL gain, additively and
omitted when not established: `CertificateNames`, `CertificateNameCount`,
`CertificateNotBefore`, `CertificateChainValid` (`*bool`),
`CertificateChainError`, `CertificateCoversSNI` (`*bool`) and
`CertificateFingerprint`. The pointers keep "not evaluated" distinct from
"evaluated and false", which is `015` R1 applied to a boolean.

The observation carries facts. Verdicts are findings, produced in `pkg/analyse`
from this observation as a pure function, consistent with every other check.

Rendered records SHALL describe each pair by name, address, provider and class,
certificate names, chain outcome, coverage and HTTP status, for example:

```
www.example.com A 192.0.2.10 [Amazon Web Services eu-west-1, dedicated] TLS: example.net (trusted, does not cover) HTTP: 301 https://example.net/
```

Records SHALL omit expiry and fingerprint, which change on every renewal and
would register as drift on every run.

When `CertificateNameCount` exceeds the retained name count, the SAN set is
truncated. Such an observation SHALL NOT be treated as a complete identity by
`SameIdentity` or used to establish that all certificate names are unrelated.

### R11 - Baseline and drift

A change in the identity presented at the same (name, address) pair between two
runs is a meaningful signal: a certificate for the owner's name replaced by one
for an unrelated domain is how a reassignment first becomes visible. It SHALL be
exposed as an observation; this spec does not require a finding for it.

- The material identity of a pair SHALL be its normalised certificate name set
  and its coverage outcome. Issuer, validity window and fingerprint SHALL be
  immaterial, because routine renewal changes all three and issuing CAs rotate
  intermediates.
- The library SHALL provide `observation.SameIdentity(a, b AddressProbe) bool`,
  comparing material identity only, for the reason `015` R3 gives for
  `SameBasis`: the judgement of which fields are material belongs to the
  library, not to each consumer.
- A pair whose address changed is not an identity change; it is a record change,
  already visible to `013` through the rendered records.
- A pair that was `unknown` in either run SHALL NOT be compared. An
  undetermined identity is not a changed one.

Identity change at the same (name, address) pair SHALL be classified by `013`
as `SURF-DRIFT-009`, the existing rule for other monitored record changes. It
SHALL not introduce a new finding ID.

### R12 - Non-destructive operation

The check SHALL perform one TLS handshake and one plain-HTTP `GET /` per probed
pair, and nothing else. It SHALL NOT exploit, authenticate, upload, send
application data over TLS, follow redirects, retry beyond what `016` allows, or
contact any address not obtained by resolving an in-scope name in the same run.

It SHALL NOT claim, allocate, request or release addresses or any other resource
at any provider. Confirming a takeover by acquiring the address is out of scope
and SHALL NOT be added behind any flag: it would require provider credentials,
would mean holding infrastructure the tool's user does not own, and would turn a
detection tool into a claiming tool. The `012` rule applies unchanged: vantage
detects; it never exploits.

The README's authorisation statement covers this check, with one addition the
check's help text SHALL also state: an address that has been reassigned belongs
to someone else, and probing it sends that party an ordinary client request.

## Non-goals

- No inside-out reconciliation against cloud inventory, and no cloud
  credentials of any kind.
- No brute-force or dictionary enumeration of names. CT remains the only
  sanctioned widening.
- No address claiming, allocation or takeover confirmation.
- No scheduling, alerting, background monitoring or automation.
- No protocols beyond TLS on 443 and plain HTTP on 80.
- No content similarity, page-title or body heuristics for ownership.
- No standalone single-purpose command in the first cut; the check is reached
  through `audit`.

## Testing

All tests SHALL be hermetic. No test SHALL contact a real third-party host, and
none SHALL be added under a live build tag. Names SHALL be RFC 2606/6761
(`example.com`, `example.net`, `example.test`); addresses SHALL be RFC 5737
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849
(`2001:db8::/32`).

- **Fake DNS.** The mock zone server used by `takeover_check_test.go` and
  `netattr_check_test.go`, serving A, AAAA, CNAME and wildcard answers.
- **Fake range data.** `netattr.Set.Lookup` checks special-purpose space first
  and short-circuits, so every documentation address resolves to
  `CategoryDocumentation` and can never be attributed to a provider. Seeding a
  `RangeStore` with documentation prefixes is therefore not sufficient on its
  own. Candidate selection SHALL call attribution through a seam tests can
  replace (the `corroborate` indirection in `takeover.go` is the precedent), and
  the test double SHALL mark the documentation ranges as cloud, one prefix per
  class. The short-circuit in production code SHALL NOT be weakened to make
  tests pass. A seeded `RangeStore` SHALL separately exercise the AWS `service`
  parsing, class derivation and the failed- and stale-source paths.
- **In-process TLS and HTTP listeners.** Loopback listeners with certificates
  generated at test time from a test CA injected through `TLSConfig.RootCAs`.
  A fake `probe.Dialer` maps each documentation address and port to a listener
  and records every dial. Certificates cover: the exact name; a wildcard
  (covering one label, not the apex, not two labels deep); an unrelated
  trusted name; an unrelated self-signed name; an expired certificate; the
  owner's name self-signed; a related non-covering name; and a certificate with
  oversized and control-character-bearing names.
- **Verdict tests,** each with its converse, for `001` to `005`, the "not a
  finding" cases, precedence, per-name grouping with mixed addresses, and the
  wildcard demotion.
- **Scope tests.** Only candidate (address, port) pairs are dialled; a
  certificate name or `Location` never causes a dial; an aliased name is never
  probed; a name outside the domain is never probed; the dialer never receives
  a hostname.
- **Budget, cap, timeout and cancellation tests,** asserting `unknown` and
  `warning:` records, never `not_responding` or a pass.
- **Coverage-state tests** for all four states, through the whole path, per the
  roadmap's testing convention: at least one end-to-end test for the condition
  the check exists to detect (`001`), and its converse, that failed queries and
  failed probes yield no finding.
- **Selection tests.** Not in any profile, including `deep`; enabled by
  `ProbeAddresses` or by naming; removed by `Skip`; refused with
  `--no-network`.
- **Serialisation tests.** Absent and empty observations are distinguishable;
  the `*bool` fields round-trip as absent, false and true; `SameIdentity` is
  true across a renewal and false across a change of name set.
- **Catalogue and registry tests.** `ValidateRegistry` passes; every
  `SURF-DANGLE-*` entry has remediation and a reference; prosecheck passes.

## Future work

- **Inside-out reconciliation** as its own spec: compare published A/AAAA
  records with the owner's cloud inventory, read with credentials the owner
  supplies. This answers ownership directly where this spec can only show
  inconsistency.
- Azure attribution, once the staleness signal the roadmap describes exists.
- Identity probing for mail exchangers through STARTTLS, using `016`'s
  declared-protocol probe.
- Further load-balancer banners, each with a citation, as they are verified.

## Resolved design decisions

1. `SURF-DANGLE-001` is High, not Critical: it is strong evidence of
   inconsistent identity but does not prove address reassignment.
2. `dangle` is opt-in and excluded from every profile, including `deep`.
3. Related domains are the audited domain and the other targets in the same
   request. Explicit sibling-brand declarations are future work.
4. Identity drift uses `SURF-DRIFT-009`; no new drift ID is introduced.
5. `SURF-DANGLE-003` is deferred. Shared-edge observations are retained, but
   the first implementation raises no finding for them.

package audit

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/miekg/dns"

	vantage "github.com/adedayo/vantage/pkg"
	"github.com/adedayo/vantage/pkg/analyse"
	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/netattr"
	"github.com/adedayo/vantage/pkg/observation"
	"github.com/adedayo/vantage/pkg/probe"
)

const (
	defaultAddressPairBudget = 64
	maxAddressesPerName      = 8
	classProviderService     = "provider-service"
)

var attributeAddress = func(set netattr.Set, address netip.Addr) netattr.Attribution {
	return set.Lookup(address)
}

func addressCheck() Check {
	return CheckFunc{
		Description: Description{
			Name:    "dangle",
			Summary: "Direct cloud-address identity: whether a published address presents an unrelated TLS identity.",
			OptIn:   true,
			Egress: EgressProfile{
				Resolver: true, TargetAddresses: true, Intrusive: true,
				ThirdParty: []ThirdPartyService{
					ServiceAWSRanges, ServiceGCPRanges,
					ServiceCloudflareRanges, ServiceFastlyRanges,
				},
			},
			Findings:       findingIDs("dangle"),
			TypicalQueries: 30,
		},
		Fn: assessAddresses,
	}
}

func assessAddresses(ctx context.Context, t Target) (Outcome, error) {
	obs := &observation.Addresses{
		Domain:  t.Domain,
		Related: relatedDomains(t.Domain, t.RelatedTargets),
	}
	if t.NoNetwork {
		return Outcome{State: finding.StateNotChecked, Observation: &finding.Observation{Addresses: obs}}, nil
	}
	if t.ProbeAddressBudget < 0 {
		return Outcome{}, fmt.Errorf("error: probe-address-budget must not be negative")
	}

	wildcards, wildcardErr := probeWildcard(ctx, t.Cache, t.Domain)
	if wildcardErr != nil {
		// Wildcard evidence only adjusts confidence. It must not suppress the
		// address assessment when those additional DNS queries fail.
	} else {
		obs.WildcardPresent = wildcards.HasWildcardAddress()
		for _, raw := range wildcards.ConsistentWildcardAddresses() {
			if address, err := netip.ParseAddr(raw); err == nil {
				obs.WildcardAddresses = append(obs.WildcardAddresses, address.Unmap())
			}
		}
	}

	ranges, rangeErr := t.Cache.Ranges().Load(ctx)
	obs.FailedSources = append(obs.FailedSources, ranges.Failed...)
	obs.StaleSources = append(obs.StaleSources, ranges.Stale...)
	obs.Provenance = append(obs.Provenance, ranges.Provenance...)
	records := rangeRecords(ranges)
	if wildcardErr != nil {
		records = append(records, "warning: wildcard address coverage unavailable: "+printableAudit(wildcardErr.Error(), 256))
	}
	records = append(records,
		"warning: Azure address attribution is unavailable; Azure-hosted addresses may be omitted")
	if rangeErr != nil {
		records = append(records, "warning: provider range coverage unavailable: "+printableAudit(rangeErr.Error(), 512))
		return Outcome{
			State: finding.StateCheckFailed, Records: records,
			Observation: &finding.Observation{Addresses: obs},
		}, rangeErr
	}

	names := dedupeHosts(append([]string{t.Domain}, hostsWithin(t.Domain, t.Hosts)...))
	sort.Strings(names)
	allAddresses := map[string][]netip.Addr{}
	lookupFailures := false
	for _, name := range names {
		addresses, alias, failures := resolveAddressName(ctx, t.Cache, name)
		if alias {
			records = append(records, name+" has a CNAME; assessed by tko")
			continue
		}
		if len(failures) > 0 {
			lookupFailures = true
			for _, failure := range failures {
				obs.DNSFailures = append(obs.DNSFailures, failure)
				records = append(records, "warning: "+failure)
			}
		}
		allAddresses[name] = addresses
		source := "host"
		if strings.EqualFold(name, t.Domain) {
			source = "apex"
		} else if t.HostSources[name] != "" {
			source = t.HostSources[name]
		}
		for _, address := range addresses {
			attribution := attributeAddress(ranges, address)
			if attribution.Special != nil || attribution.Provider == "" {
				continue
			}
			obs.Probes = append(obs.Probes, observation.AddressProbe{
				Host: name, Source: source, Address: address,
				Provider: attribution.Provider, Service: attribution.Service,
				Class: providerClass(attribution), Region: attribution.Region,
				Prefix: attribution.Prefix,
			})
		}
	}
	sort.Slice(obs.Probes, func(i, j int) bool {
		if obs.Probes[i].Host != obs.Probes[j].Host {
			return obs.Probes[i].Host < obs.Probes[j].Host
		}
		return obs.Probes[i].Address.Compare(obs.Probes[j].Address) < 0
	})

	wildcardSet := addressSet(obs.WildcardAddresses)
	for i := range obs.Probes {
		hostSet := addressSet(allAddresses[obs.Probes[i].Host])
		obs.Probes[i].Wildcard = len(wildcardSet) > 0 && sameAddressSet(hostSet, wildcardSet)
	}

	if len(obs.FailedSources) > 0 {
		records = append(records, "warning: provider attribution incomplete: "+strings.Join(obs.FailedSources, "; "))
	}
	if len(obs.StaleSources) > 0 {
		records = append(records, "warning: provider range data is stale: "+strings.Join(obs.StaleSources, "; "))
	}
	if wildcardErr == nil && obs.WildcardPresent {
		records = append(records, "wildcard address record observed")
	}
	if len(obs.Probes) == 0 {
		if lookupFailures || len(obs.FailedSources) > 0 {
			return Outcome{
				State: finding.StateCheckFailed, Records: records,
				Observation: &finding.Observation{Addresses: obs},
			}, nil
		}
		if !ranges.Complete() {
			return Outcome{
				State: finding.StateCheckFailed, Records: records,
				Observation: &finding.Observation{Addresses: obs},
			}, nil
		}
		return Outcome{
			State: finding.StateNotFound, Records: records,
			Observation: &finding.Observation{Addresses: obs},
		}, nil
	}

	probeAddressCandidates(ctx, t, obs)
	for _, warning := range probeWarnings(*obs) {
		records = append(records, "warning: "+warning)
	}
	records = append(records, addressRecords(*obs)...)

	findings := analyse.DanglingAddresses(analyse.Origin{Target: t.Domain}, *obs)
	conclusive := false
	for _, pair := range obs.Probes {
		if pair.Class == classProviderService {
			continue
		}
		if conclusivePair(pair) {
			conclusive = true
		}
	}
	if !conclusive {
		return Outcome{
			State: finding.StateCheckFailed, Records: records, Findings: findings,
			Observation: &finding.Observation{Addresses: obs},
		}, nil
	}
	return Outcome{
		State: finding.StateOK, Records: records, Findings: findings,
		Observation: &finding.Observation{Addresses: obs},
	}, nil
}

func resolveAddressName(ctx context.Context, cache *Cache, host string) ([]netip.Addr, bool, []string) {
	addresses := map[netip.Addr]bool{}
	var failures []string
	alias := false
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		msg, _, err := cache.Exchange(ctx, host, qtype)
		if err != nil && !isAbsent(err) {
			failures = append(failures, fmt.Sprintf("%s %s lookup failed: %s", host, dns.TypeToString[qtype], printableAudit(err.Error(), 256)))
			continue
		}
		if msg == nil {
			if err == nil {
				failures = append(failures, fmt.Sprintf("%s %s lookup returned no response", host, dns.TypeToString[qtype]))
			}
			continue
		}
		for _, rr := range msg.Answer {
			if !strings.EqualFold(strings.TrimSuffix(rr.Header().Name, "."), host) {
				continue
			}
			switch record := rr.(type) {
			case *dns.CNAME:
				alias = true
			case *dns.A:
				if address, ok := netip.AddrFromSlice(record.A); ok {
					addresses[address.Unmap()] = true
				}
			case *dns.AAAA:
				if address, ok := netip.AddrFromSlice(record.AAAA); ok {
					addresses[address.Unmap()] = true
				}
			}
		}
	}
	if alias {
		return nil, true, nil
	}
	result := make([]netip.Addr, 0, len(addresses))
	for address := range addresses {
		result = append(result, address)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Compare(result[j]) < 0 })
	return result, false, failures
}

func providerClass(attribution netattr.Attribution) string {
	switch attribution.Provider {
	case "Amazon Web Services":
		for _, service := range attribution.Services {
			if service == "CLOUDFRONT" {
				return "shared-edge"
			}
		}
		for _, service := range attribution.Services {
			if service == "EC2" {
				return "dedicated"
			}
		}
		return classProviderService
	case "Google Cloud":
		return "dedicated"
	case "Cloudflare", "Fastly":
		return "shared-edge"
	default:
		return classProviderService
	}
}

func probeAddressCandidates(ctx context.Context, t Target, obs *observation.Addresses) {
	budget := t.ProbeAddressBudget
	if budget == 0 {
		budget = defaultAddressPairBudget
	}
	selected := make([]int, 0, min(len(obs.Probes), budget))
	perName := map[string]int{}
	for i := range obs.Probes {
		pair := &obs.Probes[i]
		if pair.Class == classProviderService {
			pair.Skipped = classProviderService
			continue
		}
		if perName[pair.Host] >= maxAddressesPerName {
			pair.Skipped = "per-name-cap"
			continue
		}
		perName[pair.Host]++
		if len(selected) == budget {
			pair.Skipped = "budget"
			continue
		}
		pair.Probed = true
		selected = append(selected, i)
	}
	if len(selected) == 0 {
		return
	}

	allowed := make(map[string]bool, len(selected)*2)
	for _, index := range selected {
		address := obs.Probes[index].Address.String()
		allowed[net.JoinHostPort(address, "443")] = true
		allowed[net.JoinHostPort(address, "80")] = true
	}
	dialer := &addressScopeDialer{allowed: allowed, next: t.Dialer}
	prober := &probe.ServiceProber{Profile: probe.Profile{
		Name: "dangling-cloud-addresses", Timeout: probe.DefaultTimeout,
		MaxConcurrency: probe.DefaultMaxConcurrency, MaxProbes: 2 * budget,
		Allow: func(target probe.Target) error {
			if !allowed[net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port)))] {
				return errors.New("target address and port are not in the candidate set")
			}
			return nil
		},
		Dialer: dialer, IdentityOnly: true, ServerName: "",
		TLSConfig: &tls.Config{RootCAs: t.RootCAs, MinVersion: tls.VersionTLS12},
		HTTPClient: vantage.NewHTTPClient(vantage.HTTPOptions{
			Timeout: probe.DefaultTimeout, DialContext: dialer.DialContext,
		}),
		HTTPUserAgent: "vantage", HTTPMaxBodyBytes: 4 * 1024,
	}}
	tlsRequests := make([]probe.Request, 0, len(selected))
	httpRequests := make([]probe.Request, 0, len(selected))
	for _, index := range selected {
		pair := obs.Probes[index]
		tlsRequests = append(tlsRequests, probe.Request{
			Target: probe.Target{
				Host: pair.Address.String(), Port: 443, Protocol: "tls", Service: pair.Provider,
				ServerName: strings.ToLower(strings.TrimSuffix(pair.Host, ".")),
			},
			Layer: observation.ServiceLayerTLS,
		})
		httpRequests = append(httpRequests, probe.Request{
			Target: probe.Target{
				Host: pair.Address.String(), Port: 80, Protocol: "http", Service: pair.Provider,
				HTTPHost: pair.Host,
			},
			Layer: observation.ServiceLayerHTTP,
		})
	}
	tlsResults := prober.ProbeMany(ctx, tlsRequests)
	for i, result := range tlsResults {
		obs.Probes[selected[i]].TLS = &result
	}
	httpResults := prober.ProbeMany(ctx, httpRequests)
	for i, result := range httpResults {
		result.Host = obs.Probes[selected[i]].Address.String()
		result.Evidence.Address = obs.Probes[selected[i]].Address.String()
		obs.Probes[selected[i]].HTTP = &result
	}
}

type addressScopeDialer struct {
	allowed map[string]bool
	next    probe.Dialer
}

func (d *addressScopeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("error: invalid address probe endpoint: %w", err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !d.allowed[net.JoinHostPort(ip.String(), port)] {
		return nil, errors.New("error: address probe scope denied")
	}
	if d.next != nil {
		return d.next.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
}

func probeWarnings(obs observation.Addresses) []string {
	perName, overBudget, unknown := 0, 0, 0
	providerService := 0
	for _, pair := range obs.Probes {
		switch pair.Skipped {
		case "per-name-cap":
			perName++
		case "budget":
			overBudget++
		case classProviderService:
			providerService++
		}
		if pair.Probed && (pair.TLS == nil || pair.HTTP == nil ||
			pair.TLS.State == observation.ServiceUnknown ||
			pair.HTTP.State == observation.ServiceUnknown) {
			unknown++
		}
	}
	var warnings []string
	if perName > 0 {
		warnings = append(warnings, fmt.Sprintf("%d address pairs exceeded the per-name cap and were not probed", perName))
	}
	if overBudget > 0 {
		warnings = append(warnings, fmt.Sprintf("%d address pairs exceeded the probe budget and were not probed", overBudget))
	}
	if providerService > 0 {
		warnings = append(warnings, fmt.Sprintf("%d provider-service addresses were not contacted", providerService))
	}
	if unknown > 0 {
		warnings = append(warnings, fmt.Sprintf("%d address pairs have inconclusive probe results", unknown))
	}
	return warnings
}

func addressRecords(obs observation.Addresses) []string {
	records := make([]string, 0, len(obs.Probes))
	for _, pair := range obs.Probes {
		line := fmt.Sprintf("%s A/AAAA %s [%s %s, %s]", pair.Host, pair.Address,
			pair.Provider, pair.Region, pair.Class)
		if !pair.Probed {
			line += " not probed (" + pair.Skipped + ")"
			records = append(records, line)
			continue
		}
		switch {
		case pair.TLS == nil || pair.TLS.State == observation.ServiceUnknown:
			line += " TLS: unknown"
		case pair.TLS.State == observation.ServiceNotResponding:
			line += " TLS: refused"
		case pair.TLS.Evidence.CertificateFingerprint == "":
			line += " TLS: responding without certificate identity"
		default:
			line += " TLS: " + strings.Join(pair.TLS.Evidence.CertificateNames, ", ")
			switch {
			case pair.TLS.Evidence.CertificateChainValid == nil:
				line += " (chain unknown)"
			case *pair.TLS.Evidence.CertificateChainValid:
				line += " (trusted)"
			default:
				line += " (untrusted: " + pair.TLS.Evidence.CertificateChainError + ")"
			}
			if pair.TLS.Evidence.CertificateCoversSNI != nil && *pair.TLS.Evidence.CertificateCoversSNI {
				line += " (covers name)"
			} else if pair.TLS.Evidence.CertificateCoversSNI != nil {
				line += " (does not cover name)"
			}
		}
		switch {
		case pair.HTTP == nil || pair.HTTP.State == observation.ServiceUnknown:
			line += " HTTP: unknown"
		case pair.HTTP.State == observation.ServiceNotResponding:
			line += " HTTP: refused"
		default:
			line += fmt.Sprintf(" HTTP: %d", pair.HTTP.Evidence.HTTPStatus)
			if pair.HTTP.Evidence.Server != "" {
				line += " Server=" + pair.HTTP.Evidence.Server
			}
			if pair.HTTP.Evidence.Location != "" {
				line += " Location=" + pair.HTTP.Evidence.Location
			}
		}
		if pair.Wildcard {
			line += " wildcard address set"
		}
		records = append(records, line)
	}
	return records
}

func rangeRecords(ranges netattr.Set) []string {
	var records []string
	for _, source := range ranges.Provenance {
		records = append(records, fmt.Sprintf("provenance: %s ranges from %s fetched %s",
			source.Provider, source.URL, source.Fetched.UTC().Format("2006-01-02T15:04:05Z")))
	}
	return records
}

func conclusivePair(pair observation.AddressProbe) bool {
	if pair.TLS == nil || pair.HTTP == nil {
		return false
	}
	if pair.TLS.State == observation.ServiceResponding {
		return true
	}
	return pair.TLS.State == observation.ServiceNotResponding &&
		(pair.HTTP.State == observation.ServiceResponding ||
			pair.HTTP.State == observation.ServiceNotResponding)
}

func relatedDomains(domain string, targets []string) []string {
	related := map[string]bool{strings.ToLower(strings.TrimSuffix(domain, ".")): true}
	for _, target := range targets {
		target = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
		if target != "" {
			related[target] = true
		}
	}
	result := make([]string, 0, len(related))
	for target := range related {
		result = append(result, target)
	}
	sort.Strings(result)
	return result
}

func addressSet(addresses []netip.Addr) map[netip.Addr]bool {
	set := make(map[netip.Addr]bool, len(addresses))
	for _, address := range addresses {
		set[address.Unmap()] = true
	}
	return set
}

func sameAddressSet(a, b map[netip.Addr]bool) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for address := range a {
		if !b[address] {
			return false
		}
	}
	return true
}

func printableAudit(value string, maxBytes int) string {
	var builder strings.Builder
	for _, r := range value {
		if !unicode.IsPrint(r) {
			continue
		}
		if builder.Len()+len(string(r)) > maxBytes {
			break
		}
		builder.WriteRune(r)
	}
	return builder.String()
}

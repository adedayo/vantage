package analyse

import (
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/adedayo/vantage/pkg/finding"
	"github.com/adedayo/vantage/pkg/observation"
)

// DanglingAddresses evaluates direct-address identity observations. It does
// not infer ownership: only the narrowly specified inconsistent identities
// and reachability states produce findings.
func DanglingAddresses(o Origin, obs observation.Addresses) []finding.Finding {
	addressCounts := make(map[string]int)
	type grouped struct {
		host     string
		id       string
		pairs    []observation.AddressProbe
		redirect bool
	}
	groups := map[string]*grouped{}
	var keys []string

	add := func(id string, pair observation.AddressProbe, redirect bool) {
		key := pair.Host + "\x00" + id
		group, ok := groups[key]
		if !ok {
			group = &grouped{host: pair.Host, id: id}
			groups[key] = group
			keys = append(keys, key)
		}
		group.pairs = append(group.pairs, pair)
		group.redirect = group.redirect || redirect
	}

	for _, pair := range obs.Probes {
		addressCounts[pair.Host]++
		if !pair.Probed || pair.Class != "dedicated" {
			continue
		}

		if unrelatedCertificate(pair, obs.Related) {
			if pair.TLS.Evidence.CertificateChainValid != nil &&
				*pair.TLS.Evidence.CertificateChainValid {
				add("SURF-DANGLE-001", pair, false)
			} else if pair.TLS.Evidence.CertificateChainValid != nil &&
				!*pair.TLS.Evidence.CertificateChainValid {
				add("SURF-DANGLE-002", pair, false)
			}
		} else if pair.TLS != nil &&
			pair.TLS.State == observation.ServiceNotResponding &&
			pair.HTTP != nil && pair.HTTP.State == observation.ServiceResponding &&
			unrelatedRedirect(pair.HTTP.Evidence.Location, obs.Related) {
			add("SURF-DANGLE-002", pair, true)
		}

		if pair.TLS != nil && pair.HTTP != nil &&
			pair.TLS.State == observation.ServiceNotResponding &&
			pair.HTTP.State == observation.ServiceNotResponding {
			add("SURF-DANGLE-005", pair, false)
		}
		if pair.HTTP != nil && pair.HTTP.State == observation.ServiceResponding {
			if _, ok := recognizedLoadBalancerBanner(pair.Provider, pair.HTTP.Evidence.Server); ok {
				add("SURF-DANGLE-004", pair, false)
			}
		}
	}

	sort.Strings(keys)
	findings := make([]finding.Finding, 0, len(keys))
	for _, key := range keys {
		group := groups[key]
		evidence := []finding.Evidence{
			finding.ComputedEvidence("dangle.host", group.host),
			finding.ComputedEvidence("dangle.affected_addresses",
				strconv.Itoa(len(group.pairs))+" of "+
					strconv.Itoa(addressCounts[group.host])+" provider-attributed addresses"),
		}
		wildcard := false
		for _, pair := range group.pairs {
			evidence = append(evidence,
				finding.ComputedEvidence("dangle.address", pair.Address.String()),
				finding.ComputedEvidence("dangle.provider", pair.Provider),
				finding.ComputedEvidence("dangle.class", pair.Class),
				finding.ComputedEvidence("dangle.prefix", pair.Prefix.String()))
			if pair.Region != "" {
				evidence = append(evidence, finding.ComputedEvidence("dangle.region", pair.Region))
			}
			if group.id == "SURF-DANGLE-004" {
				if banner, ok := recognizedLoadBalancerBanner(pair.Provider, pair.HTTP.Evidence.Server); ok {
					evidence = append(evidence,
						finding.ComputedEvidence("dangle.load_balancer_banner",
							banner.Prefix+" (database v"+loadBalancerBannerVersion+")"),
						finding.ComputedEvidence("dangle.load_balancer_reference", banner.Reference))
				}
			}
			if pair.TLS != nil && pair.TLS.State == observation.ServiceResponding {
				evidence = append(evidence,
					finding.ComputedEvidence("dangle.certificate.names",
						strings.Join(pair.TLS.Evidence.CertificateNames, ", ")))
				if pair.TLS.Evidence.CertificateChainValid != nil {
					evidence = append(evidence, finding.ComputedEvidence("dangle.certificate.chain_valid",
						strconvBool(*pair.TLS.Evidence.CertificateChainValid)))
				}
				if pair.TLS.Evidence.CertificateCoversSNI != nil {
					evidence = append(evidence, finding.ComputedEvidence("dangle.certificate.covers_name",
						strconvBool(*pair.TLS.Evidence.CertificateCoversSNI)))
				}
			}
			if group.id == "SURF-DANGLE-002" && group.redirect &&
				pair.TLS != nil && pair.TLS.State == observation.ServiceNotResponding &&
				pair.HTTP != nil && unrelatedRedirect(pair.HTTP.Evidence.Location, obs.Related) {
				evidence = append(evidence,
					finding.ComputedEvidence("dangle.http.location", pair.HTTP.Evidence.Location))
			}
			wildcard = wildcard || pair.Wildcard
		}

		f := finding.New(group.id, o.Target, evidence...)
		if group.redirect {
			f = f.WithConfidence(finding.ConfidenceLow)
		}
		if wildcard {
			f = f.WithConfidence(finding.ConfidenceLow).
				WithEvidence(finding.ComputedEvidence("dangle.wildcard_zone", "true")).
				WithDescription("The address set matches the zone's wildcard answer, so this record may have been synthesised.")
		}
		findings = append(findings, f)
	}
	return findings
}

func unrelatedCertificate(pair observation.AddressProbe, related []string) bool {
	if pair.TLS == nil || pair.TLS.State != observation.ServiceResponding {
		return false
	}
	evidence := pair.TLS.Evidence
	if evidence.CertificateCoversSNI == nil || *evidence.CertificateCoversSNI ||
		evidence.CertificateNameCount == 0 ||
		evidence.CertificateNameCount != len(evidence.CertificateNames) {
		return false
	}
	for _, name := range evidence.CertificateNames {
		if isRelatedName(strings.TrimPrefix(strings.ToLower(name), "*."), related) {
			return false
		}
	}
	return true
}

func unrelatedRedirect(location string, related []string) bool {
	redirect, err := url.Parse(location)
	if err != nil || !redirect.IsAbs() || redirect.Host == "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(redirect.Hostname()), ".")
	return host != "" && !isRelatedName(host, related)
}

func isRelatedName(name string, related []string) bool {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for _, candidate := range related {
		candidate = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
		if name == candidate || strings.HasSuffix(name, "."+candidate) {
			return true
		}
	}
	return false
}

func strconvBool(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

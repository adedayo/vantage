// Package discovery collects externally visible hostnames before assessment.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/miekg/dns"

	vantage "github.com/adedayo/vantage/pkg"
	"github.com/adedayo/vantage/pkg/observation"
)

const (
	DefaultMaxHosts = 1000
	DefaultBudget   = 200
)

// Source returns names, never authoritative current addresses.
type Source interface {
	Name() string
	Search(context.Context, string) ([]string, []string, error)
}

type SourceResult = observation.DiscoverySource
type Host = observation.DiscoveredHost
type Result = observation.Discovery

// Options are explicit per-run choices. HistoryDir empty disables disk access.
type Options struct {
	Active     bool
	Budget     int
	MaxHosts   int
	HistoryDir string
}

func (o Options) Validate() error {
	if o.Budget < 0 || o.MaxHosts < 0 {
		return fmt.Errorf("error: discovery budgets must not be negative")
	}
	if o.Budget > 0 && !o.Active {
		return fmt.Errorf("error: discovery budget requires active discovery")
	}
	return nil
}

// Normalise rejects wildcard identities, addresses and out-of-scope names.
func Normalise(domain, name string) string {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if name != domain && !strings.HasSuffix(name, "."+domain) {
		return ""
	}
	if len(name) > 253 || net.ParseIP(name) != nil {
		return ""
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return ""
			}
		}
	}
	return name
}

// Exchange is supplied by the audit's memoising, scope-guarded resolver.
type Exchange func(context.Context, string, uint16) (*dns.Msg, string, error)

func resolve(ctx context.Context, exchange Exchange, name string) (string, error) {
	var failures []string
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
		if err := ctx.Err(); err != nil {
			return "unknown", err
		}
		msg, _, err := exchange(ctx, name, typ)
		if err != nil {
			if errors.Is(err, vantage.ErrNotFound) {
				continue
			}
			failures = append(failures, err.Error())
			continue
		}
		if msg == nil {
			failures = append(failures, "empty DNS response")
			continue
		}
		if msg.Rcode == dns.RcodeNameError {
			continue
		}
		if msg.Rcode != dns.RcodeSuccess {
			failures = append(failures, fmt.Sprintf("DNS rcode %d", msg.Rcode))
			continue
		}
		for _, rr := range msg.Answer {
			if strings.EqualFold(strings.TrimSuffix(rr.Header().Name, "."), name) {
				switch rr.(type) {
				case *dns.A, *dns.AAAA, *dns.CNAME:
					return "resolves", nil
				}
			}
		}
	}
	if len(failures) > 0 {
		return "unknown", fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return "absent", nil
}

// Run unions independent sources and validates the bounded candidate set.
// A partial result is returned with its diagnostics rather than discarded.
func Run(ctx context.Context, domain string, supplied []string, sources []Source, exchange Exchange, opts Options) (Result, error) {
	result := Result{Domain: domain, Hosts: []Host{}, Sources: []SourceResult{},
		Warnings: []string{"External discovery is best effort; the grade describes assessed findings, not inventory completeness."}}
	if err := opts.Validate(); err != nil {
		return result, err
	}
	if Normalise(domain, domain) == "" || exchange == nil {
		return result, fmt.Errorf("error: discovery requires a valid domain and resolver")
	}
	maxHosts := opts.MaxHosts
	if maxHosts == 0 {
		maxHosts = DefaultMaxHosts
	}
	candidates := map[string]map[string]bool{}
	add := func(name, source string) {
		name = Normalise(domain, name)
		if name == "" {
			return
		}
		if candidates[name] == nil {
			candidates[name] = map[string]bool{}
		}
		candidates[name][source] = true
	}
	for _, host := range supplied {
		add(host, "host")
	}
	history, err := loadHistory(opts.HistoryDir, domain)
	if err != nil {
		result.Partial = true
		result.Warnings = append(result.Warnings, "history: "+err.Error())
	}
	for _, h := range history {
		add(h.Name, "history")
		for _, source := range h.Sources {
			add(h.Name, source)
		}
	}
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		names, warnings, err := source.Search(ctx, domain)
		sr := SourceResult{Name: source.Name(), State: "ok", Warnings: warnings}
		valid := map[string]bool{}
		for _, name := range names {
			if n := Normalise(domain, name); n != "" {
				valid[n] = true
				add(n, source.Name())
			}
		}
		sr.Count = len(valid)
		if err != nil {
			sr.State, sr.Error = "check_failed", err.Error()
		}
		if err != nil || len(warnings) > 0 {
			result.Partial = true
			sr.State = "check_failed"
		}
		result.Sources = append(result.Sources, sr)
	}
	if opts.Active {
		// Any wildcard response suppresses guesses, even if its address rotates.
		for i := 0; i < 3; i++ {
			label, err := wildcardLabel()
			if err != nil {
				return result, err
			}
			status, err := resolve(ctx, exchange, label+"."+domain)
			if status != "absent" || err != nil {
				result.ActiveSuppressed, result.Partial = true, true
				result.Warnings = append(result.Warnings, "Active guesses suppressed: wildcard DNS responds or wildcard validation is inconclusive.")
				break
			}
		}
		if !result.ActiveSuppressed {
			budget := opts.Budget
			if budget == 0 {
				budget = DefaultBudget
			}
			guesses := generate(domain, candidates)
			if len(guesses) > budget {
				guesses = guesses[:budget]
				result.ActiveLimited, result.Partial = true, true
			}
			for _, name := range guesses {
				add(name, "generated")
			}
			result.Generated = len(guesses)
		}
	}
	names := make([]string, 0, len(candidates))
	for name := range candidates {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := candidates[names[i]]["host"], candidates[names[j]]["host"]
		if a != b {
			return a
		}
		return names[i] < names[j]
	})
	result.Candidates = len(names)
	if len(names) > maxHosts {
		result.Omitted, result.Partial = len(names)-maxHosts, true
		names = names[:maxHosts]
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		h := Host{Name: name, Sources: []string{}}
		for source := range candidates[name] {
			h.Sources = append(h.Sources, source)
		}
		sort.Strings(h.Sources)
		h.Status, err = resolve(ctx, exchange, name)
		if err != nil {
			h.Error, result.Partial = err.Error(), true
		}
		result.Hosts = append(result.Hosts, h)
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	// Do not replace corrupt history with a success-shaped empty inventory.
	if opts.HistoryDir != "" {
		if err := saveHistory(opts.HistoryDir, domain, result.Hosts); err != nil {
			result.Partial = true
			result.Warnings = append(result.Warnings, "history: "+err.Error())
		}
	}
	return result, nil
}

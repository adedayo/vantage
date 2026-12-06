// Package scope enforces operator-declared target boundaries for autonomous
// CLI and MCP invocations.
//
// When an allow list or deny list is configured, out-of-scope targets are
// refused explicitly rather than silently skipped so an agent or automation
// caller learns immediately that it exceeded its authorised boundary.
package scope

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

// Policy constrains which hostnames and domains vantage may assess.
// An empty Allow list permits any target not matched by Deny.
type Policy struct {
	Allow []string
	Deny  []string
}

// Load merges explicit CLI/config lists with an optional scope file path
// (or VANTAGE_SCOPE_FILE when filePath is empty).
//
// Scope files contain one rule per line: blank lines and '#' comments are
// ignored; lines prefixed with '!' add deny rules and all other lines add
// allow rules.
func Load(allow, deny []string, filePath string) (Policy, error) {
	p := Policy{
		Allow: normalizeList(allow),
		Deny:  normalizeList(deny),
	}

	path := strings.TrimSpace(filePath)
	if path == "" {
		path = strings.TrimSpace(os.Getenv("VANTAGE_SCOPE_FILE"))
	}
	if path == "" {
		return p, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return Policy{}, fmt.Errorf("scope file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "!") {
			if rule := normalizeHost(strings.TrimPrefix(line, "!")); rule != "" {
				p.Deny = append(p.Deny, rule)
			}
			continue
		}
		if rule := normalizeHost(line); rule != "" {
			p.Allow = append(p.Allow, rule)
		}
	}
	if err := scanner.Err(); err != nil {
		return Policy{}, fmt.Errorf("reading scope file %q: %w", path, err)
	}
	return p, nil
}

// Active reports whether any allow or deny boundary is configured.
func (p Policy) Active() bool {
	return len(p.Allow) > 0 || len(p.Deny) > 0
}

// Check validates target against the scope policy. Deny rules take precedence
// over allow rules. When Allow is non-empty, the target must match at least
// one allow entry (exact domain or descendant subdomain).
func (p Policy) Check(target string) error {
	host := normalizeHost(target)
	if host == "" {
		return fmt.Errorf("empty target is outside authorised scope")
	}
	for _, d := range p.Deny {
		if matchesDomain(host, d) {
			return fmt.Errorf("target %q is denied by scope rule %q", host, d)
		}
	}
	if len(p.Allow) == 0 {
		return nil
	}
	for _, a := range p.Allow {
		if matchesDomain(host, a) {
			return nil
		}
	}
	return fmt.Errorf("target %q is outside authorised scope", host)
}

func normalizeList(items []string) []string {
	var out []string
	for _, item := range items {
		for _, part := range strings.Split(item, ",") {
			if norm := normalizeHost(part); norm != "" {
				out = append(out, norm)
			}
		}
	}
	return out
}

func normalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(strings.TrimSpace(s))
}

func matchesDomain(host, rule string) bool {
	if host == rule {
		return true
	}
	return strings.HasSuffix(host, "."+rule)
}

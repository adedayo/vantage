package discovery

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strings"
)

func wildcardLabel() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "vantage-" + hex.EncodeToString(buf[:]), nil
}

func generate(domain string, known map[string]map[string]bool) []string {
	// A small generic vocabulary is intentionally not an exhaustive wordlist.
	labels := []string{"www", "mail", "api", "app", "portal", "research", "dev",
		"test", "stage", "staging", "qa", "admin", "vpn", "remote", "auth", "sso",
		"support", "docs", "status", "cdn", "assets", "images", "old", "legacy", "demo",
		"beta", "mobile", "web", "ftp", "smtp"}
	var extra []string
	for name := range known {
		label := strings.TrimSuffix(name, "."+domain)
		if name == domain || strings.Contains(label, ".") {
			continue
		}
		label = strings.TrimRight(label, "0123456789")
		if label != "" {
			extra = append(extra, label)
		}
	}
	sort.Strings(extra)
	labels = append(labels, extra...)
	seen := map[string]bool{}
	var names []string
	for _, label := range labels {
		for _, suffix := range []string{"", "1", "2", "3", "-dev", "-test", "-staging"} {
			name := label + suffix + "." + domain
			if Normalise(domain, name) == "" || seen[name] || known[name] != nil {
				continue
			}
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

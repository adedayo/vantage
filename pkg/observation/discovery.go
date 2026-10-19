package observation

// DiscoverySource records the outcome of one independently queried dataset.
type DiscoverySource struct {
	Name     string   `json:"name"`
	State    string   `json:"state"`
	Count    int      `json:"count"`
	Warnings []string `json:"warnings,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// DiscoveredHost preserves name provenance independently of current DNS state.
type DiscoveredHost struct {
	Name    string   `json:"name"`
	Sources []string `json:"sources"`
	Status  string   `json:"status"`
	Error   string   `json:"error,omitempty"`
}

// Discovery reports inventory coverage, never a claim of exhaustive discovery.
type Discovery struct {
	Domain           string            `json:"domain"`
	Sources          []DiscoverySource `json:"sources"`
	Hosts            []DiscoveredHost  `json:"hosts"`
	Candidates       int               `json:"candidates"`
	Omitted          int               `json:"omitted"`
	Generated        int               `json:"generated"`
	ActiveLimited    bool              `json:"active_limited"`
	ActiveSuppressed bool              `json:"active_suppressed"`
	Partial          bool              `json:"partial"`
	Warnings         []string          `json:"warnings"`
}

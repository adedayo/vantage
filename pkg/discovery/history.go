package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// The lock protects read/merge/write updates within a process. Independent CLI
// processes use atomic replacement but cannot merge simultaneous snapshots.
var historyMu sync.Mutex

type historyFile struct {
	Version int    `json:"version"`
	Domain  string `json:"domain"`
	Hosts   []Host `json:"hosts"`
}

func historyPath(dir, domain string) (string, error) {
	if Normalise(domain, domain) != domain {
		return "", fmt.Errorf("invalid history domain")
	}
	return filepath.Join(dir, domain+".json"), nil
}

func loadHistory(dir, domain string) ([]Host, error) {
	if dir == "" {
		return nil, nil
	}
	path, err := historyPath(dir, domain)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf("history exceeds %d bytes", maxResponseBytes)
	}
	var entry historyFile
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, fmt.Errorf("invalid history: %w", err)
	}
	if entry.Version != 1 || entry.Domain != domain {
		return nil, fmt.Errorf("unsupported history version or mismatched domain")
	}
	for _, h := range entry.Hosts {
		if Normalise(domain, h.Name) != h.Name {
			return nil, fmt.Errorf("history contains invalid or out-of-scope name")
		}
	}
	return entry.Hosts, nil
}

func saveHistory(dir, domain string, hosts []Host) error {
	historyMu.Lock()
	defer historyMu.Unlock()
	existing, err := loadHistory(dir, domain)
	if err != nil {
		return err
	}
	byName := map[string]Host{}
	for _, h := range existing {
		byName[h.Name] = h
	}
	for _, h := range hosts {
		if h.Status != "resolves" {
			continue
		}
		if old, ok := byName[h.Name]; ok {
			seen := map[string]bool{}
			for _, s := range append(old.Sources, h.Sources...) {
				seen[s] = true
			}
			h.Sources = nil
			for s := range seen {
				h.Sources = append(h.Sources, s)
			}
			sort.Strings(h.Sources)
		}
		byName[h.Name] = h
	}
	entry := historyFile{Version: 1, Domain: domain, Hosts: []Host{}}
	for _, h := range byName {
		entry.Hosts = append(entry.Hosts, h)
	}
	sort.Slice(entry.Hosts, func(i, j int) bool { return entry.Hosts[i].Name < entry.Hosts[j].Name })
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("history exceeds %d bytes; previous history preserved", maxResponseBytes)
	}
	path, err := historyPath(dir, domain)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".discovery-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

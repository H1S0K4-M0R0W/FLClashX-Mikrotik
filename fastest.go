package main

import (
	"errors"
	yaml "go.yaml.in/yaml/v3"
	"net/url"
	"os"
	"sort"
	"strings"
)

func fastestNames() []string {
	raw := os.Getenv("MIHOMO_FASTEST_PROFILES")
	if raw == "" {
		return nil
	}
	names := strings.Split(raw, ",")
	for i := range names {
		names[i] = strings.TrimSpace(names[i])
	}
	return names
}
func fastestMember(name string) bool {
	for _, v := range fastestNames() {
		if v == name {
			return true
		}
	}
	return false
}
func validateFastest() error {
	seen := map[string]bool{}
	for _, name := range fastestNames() {
		if name == "" || seen[name] || len(name) > 128 {
			return errors.New("MIHOMO_FASTEST_PROFILES")
		}
		seen[name] = true
	}
	u, e := url.Parse(healthURL())
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("MIHOMO_HEALTH_URL")
	}
	return nil
}
func healthURL() string { return env("MIHOMO_HEALTH_URL", "https://www.gstatic.com/generate_204") }

// Legacy names seed the shared pool only. A saved UI choice always wins.
func strategy(p Profile) string {
	if p.Strategy != "" {
		return p.Strategy
	}
	if fastestMember(p.Name) {
		return "pool"
	}
	if transparent() {
		raw, _ := parse(p.Raw)
		if peers, _ := raw["proxies"].([]any); len(peers) > 0 {
			if p.Override != "" {
				o, _ := parse(p.Override)
				for _, key := range []string{"rules", "proxies", "proxy-groups"} {
					if o[key] != nil {
						return "original"
					}
				}
			}
			return "auto"
		}
	}
	return "original"
}
func shared(p Profile) bool { return strategy(p) == "pool" }
func pooled(s State, p Profile) (Profile, error) {
	mode := strategy(p)
	switch mode {
	case "original":
		return p, nil
	case "auto", "pool":
	default:
		return p, errors.New("invalid profile strategy")
	}
	if p.Override != "" {
		o, e := parse(p.Override)
		if e != nil {
			return p, e
		}
		for _, key := range []string{"rules", "proxies", "proxy-groups"} {
			if _, ok := o[key]; ok {
				return p, errors.New("FASTEST: use original strategy for override " + key)
			}
		}
	}
	names := []string{p.Name}
	if mode == "pool" {
		for name, other := range s.Profiles {
			if name != p.Name && shared(other) {
				names = append(names, name)
			}
		}
		sort.Strings(names)
	}
	var nodes, labels []any
	for _, name := range names {
		source := s.Profiles[name]
		if name == p.Name {
			source = p
		}
		raw, e := parse(source.Raw)
		if e != nil {
			return p, e
		}
		peers, ok := raw["proxies"].([]any)
		if !ok || len(peers) == 0 {
			return p, errors.New("FASTEST requires a nonempty proxies list")
		}
		before := len(nodes)
		for _, peer := range peers {
			m, ok := peer.(M)
			label, _ := m["name"].(string)
			kind, _ := m["type"].(string)
			switch strings.ToLower(kind) {
			case "direct", "reject", "reject-drop", "pass", "compatible":
				continue
			}
			if !ok || label == "" || kind == "" || m["dialer-proxy"] != nil {
				return p, errors.New("FASTEST requires independent proxy nodes")
			}
			m["name"] = name + " · " + label
			labels = append(labels, m["name"])
			nodes = append(nodes, m)
		}
		if len(nodes) == before {
			return p, errors.New("FASTEST: no usable proxy nodes")
		}
	}
	group := M{"name": "FASTEST", "type": "url-test", "proxies": labels, "url": healthURL(), "interval": 300, "timeout": 5000, "lazy": false, "expected-status": 204, "tolerance": 0, "empty-fallback": "REJECT"}
	selector := M{"name": "FCX", "type": "select", "proxies": append([]any{"FASTEST"}, labels...)}
	b, e := yaml.Marshal(M{"mode": "rule", "ipv6": false, "proxies": nodes, "proxy-groups": []M{group, selector}, "rules": []string{"MATCH,FCX"}})
	if e != nil {
		return p, e
	}
	p.Raw = string(b)
	return p, nil
}
func candidateCheck(s State, p Profile) ([]byte, error) {
	candidate, e := pooled(s, p)
	if e != nil {
		return nil, e
	}
	return check(candidate)
}

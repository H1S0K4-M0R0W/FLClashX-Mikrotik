package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

type catalogData struct {
	Source   string   `json:"source"`
	Domains  []string `json:"domains"`
	Telegram []string `json:"telegram"`
}

var catalog catalogData
var telegramNets []netip.Prefix
var targets = map[string][]string{}
var probes = map[string]M{}
var inflight = make(chan struct{}, 3)

func init() {
	if err := json.Unmarshal([]byte(serviceCatalog), &catalog); err != nil {
		panic(err)
	}
	for _, prefix := range catalog.Telegram {
		telegramNets = append(telegramNets, netip.MustParsePrefix(prefix))
	}
	for _, domain := range catalog.Domains {
		name := service(M{"host": domain})
		if name == "other" {
			name = domain
			knownServices[domain] = name
		}
		targets[name] = append(targets[name], domain)
	}
	for name, preferred := range map[string]string{"OpenAI": "chatgpt.com", "YouTube": "youtube.com", "Instagram": "instagram.com", "Discord": "discord.com", "Telegram": "telegram.org", "X": "x.com", "WhatsApp": "whatsapp.com"} {
		hosts := targets[name]
		for i, h := range hosts {
			if h == preferred {
				hosts[0], hosts[i] = hosts[i], hosts[0]
				break
			}
		}
	}
}

func sniffDefaults() M {
	return M{"enable": true, "parse-pure-ip": true, "override-destination": false, "sniff": M{
		"HTTP": M{"ports": []string{"80", "8080", "8888"}},
		"TLS":  M{"ports": []string{"443", "8443"}},
		"QUIC": M{"ports": []string{"443", "8443"}},
	}}
}

func activeStats(conns []any, names bool) M {
	result := M{}
	for _, v := range conns {
		c, _ := v.(M)
		meta, _ := c["metadata"].(M)
		name := service(meta)
		row, _ := result[name].(M)
		if row == nil {
			row = M{"tcp": 0, "udp": 0, "connections": 0, "upload": float64(0), "download": float64(0), "routes": map[string]int{}}
			result[name] = row
		}
		network, _ := meta["network"].(string)
		if network == "tcp" || network == "udp" {
			row[network] = row[network].(int) + 1
		}
		row["connections"] = row["connections"].(int) + 1
		for _, key := range []string{"upload", "download"} {
			n, _ := c[key].(float64)
			row[key] = row[key].(float64) + n
		}
		chain, _ := c["chains"].([]any)
		route := "unknown"
		if len(chain) > 0 {
			if label, _ := chain[0].(string); label != "" {
				route = label
				if !names && label != "DIRECT" && label != "REJECT" {
					route = "proxy"
				}
			}
		}
		row["routes"].(map[string]int)[route]++
	}
	return result
}

func leaf(all M, name string) string {
	for i := 0; i < 12; i++ {
		p, _ := all[name].(M)
		if p == nil {
			return ""
		}
		next, _ := p["now"].(string)
		if next == "" {
			if p["all"] != nil {
				return ""
			}
			return name
		}
		name = next
	}
	return ""
}

func routing(d, all M) {
	d["fastest"] = leaf(all, "FASTEST")
	switch d["mode"] {
	case "global":
		d["selected"] = leaf(all, "GLOBAL")
	case "direct":
		d["selected"] = "DIRECT"
	case "rule":
		if d["matchFCX"] == true {
			d["selected"] = leaf(all, "FCX")
		}
	}
}

func serviceView() M {
	d := reportDetails(true)
	delete(d, "connectionRoutes")
	names := []string{}
	for name := range targets {
		names = append(names, name)
	}
	sort.Strings(names)
	d["catalog"] = targets
	d["order"] = names
	d["source"] = catalog.Source
	return d
}

// Only the authenticated admin may schedule a probe. No client-supplied URL.
func probeService(name, choice string) (M, error) {
	hosts := targets[name]
	if len(hosts) == 0 || child == nil || childExited() {
		return nil, errors.New("service unavailable")
	}
	if probes[name]["pending"] == true {
		return probes[name], nil
	}
	if choice != "DIRECT" && choice != "" {
		return nil, errors.New("invalid route")
	}
	route := choice
	if route == "" {
		d := reportDetails(true)
		route, _ = d["selected"].(string)
	}
	if route == "" || route == "." || route == ".." || strings.ContainsAny(route, "/\\") || route == "REJECT" {
		return nil, errors.New("no test route")
	}
	select {
	case inflight <- struct{}{}:
	default:
		return nil, errors.New("busy")
	}
	host := hosts[0]
	if host == "youtube.com" {
		host = "www.youtube.com"
	}
	if host == "telegram.org" {
		host = "web.telegram.org"
	}
	path := "/proxies/" + url.PathEscape(route) + "/delay?timeout=5000&url=" + url.QueryEscape("https://"+host+"/")
	pending := M{"pending": true, "route": route, "host": host}
	probes[name] = pending
	current := child
	go func() {
		defer func() { <-inflight }()
		value, err := controllerRequest("GET", path, "")
		mu.Lock()
		defer mu.Unlock()
		if child != current {
			return
		}
		m, _ := value.(M)
		result := M{"time": time.Now().Unix(), "route": route, "host": host}
		if ms, ok := m["delay"].(float64); err == nil && ok && ms > 0 {
			result["ms"] = ms
		} else {
			result["error"] = true
		}
		probes[name] = result
	}()
	return pending, nil
}

// Controller chains are ordered from the concrete outbound to its selectors.
func connectionRoutes(conns []any) []M {
	rows := make([]M, 0, min(300, len(conns)))
	for _, item := range conns {
		if len(rows) >= 300 {
			break
		}
		conn, _ := item.(M)
		meta, _ := conn["metadata"].(M)
		proto, _ := meta["network"].(string)
		if proto != "tcp" && proto != "udp" {
			proto = "other"
		}
		route := []string{}
		chain, _ := conn["chains"].([]any)
		for i := len(chain) - 1; i >= 0; i-- {
			if s, ok := chain[i].(string); ok {
				route = append(route, s)
			}
		}
		up, _ := conn["upload"].(float64)
		down, _ := conn["download"].(float64)
		rows = append(rows, M{"service": service(meta), "network": proto, "chain": route, "upload": up, "download": down})
	}
	return rows
}

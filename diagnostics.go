package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var access struct {
	sync.Mutex
	named         bool
	hash          [32]byte
	expires, next time.Time
}

func diagnosticAccess(issue bool, routes ...bool) M {
	access.Lock()
	defer access.Unlock()
	access.named = issue && len(routes) > 0 && routes[0]
	access.hash = [32]byte{}
	access.expires = time.Time{}
	access.next = time.Time{}
	if !issue {
		return M{"enabled": false}
	}
	key := token()
	access.hash = sha256.Sum256([]byte(key))
	access.expires = time.Now().Add(30 * time.Minute)
	return M{"token": key, "expires": access.expires.Unix()}
}
func diagnosticExpiry() int64 {
	access.Lock()
	defer access.Unlock()
	if time.Now().Before(access.expires) {
		return access.expires.Unix()
	}
	return 0
}
func diagnosticHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(405)
		return
	}
	header := r.Header.Get("Authorization")
	digest := sha256.Sum256([]byte(strings.TrimPrefix(header, "Bearer ")))
	access.Lock()
	now := time.Now()
	valid := strings.HasPrefix(header, "Bearer ") && subtle.ConstantTimeCompare(digest[:], access.hash[:]) == 1 && now.Before(access.expires)
	named := access.named
	limited := now.Before(access.next)
	if valid && !limited {
		access.next = now.Add(2 * time.Second)
	}
	access.Unlock()
	if !valid {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(401)
		return
	}
	if limited {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(429)
		return
	}
	if !mu.TryLock() {
		w.WriteHeader(503)
		return
	}
	defer mu.Unlock()
	json.NewEncoder(w).Encode(reportDetails(named))
}
func coreRSS() any {
	if child == nil || childExited() {
		return nil
	}
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", child.Process.Pid))
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			if len(f) > 1 {
				n, e := strconv.ParseInt(f[1], 10, 64)
				if e == nil && n > 0 {
					return n * 1024
				}
			}
		}
	}
	return nil
}
func gatewayCounters() any {
	if !gatewayConfigured {
		return nil
	}
	out, e := netCommand("/usr/sbin/nft", "", "list", "chain", "ip", "fcx_gateway", "ingress")
	if e != nil {
		return nil
	}
	return readCounters(out)
}
func readCounters(out string) M {
	result := M{}
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "tproxy to ") {
			continue
		}
		kind := "combined"
		if strings.Contains(line, "l4proto tcp ") {
			kind = "tcp"
		} else if strings.Contains(line, "l4proto udp ") {
			kind = "udp"
		}
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "packets" && i+1 < len(fields) {
				if n, e := strconv.ParseUint(fields[i+1], 10, 64); e == nil {
					result[kind] = n
				}
			}
		}
	}
	return result
}

var knownServices = map[string]string{
	"openai.com": "OpenAI", "chatgpt.com": "OpenAI", "oaistatic.com": "OpenAI", "oaiusercontent.com": "OpenAI",
	"youtube.com": "YouTube", "youtu.be": "YouTube", "googlevideo.com": "YouTube", "ytimg.com": "YouTube", "youtubei.googleapis.com": "YouTube",
	"discord.com": "Discord", "discord.gg": "Discord", "discordapp.com": "Discord", "discord.media": "Discord", "discordapp.net": "Discord",
	"t.me": "Telegram", "telegram.me": "Telegram", "telegram.org": "Telegram", "instagram.com": "Instagram", "cdninstagram.com": "Instagram",
	"whatsapp.com": "WhatsApp", "whatsapp.net": "WhatsApp", "x.com": "X", "twimg.com": "X", "tiktok.com": "TikTok", "gemini.google.com": "Gemini", "generativelanguage.googleapis.com": "Gemini",
}

func service(meta M) string {
	for _, key := range []string{"sniffHost", "host"} {
		host, _ := meta[key].(string)
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		for host != "" {
			if s := knownServices[host]; s != "" {
				return s
			}
			_, host, _ = strings.Cut(host, ".")
		}
	}
	if raw, ok := meta["destinationIP"].(string); ok {
		if ip, e := netip.ParseAddr(raw); e == nil {
			for _, prefix := range telegramNets {
				if prefix.Contains(ip.Unmap()) {
					return "Telegram"
				}
			}
		}
	}
	return "other"
}
func flowCounts(conns []any) map[string]int {
	counts := map[string]int{}
	for _, c := range conns {
		conn, _ := c.(M)
		meta, _ := conn["metadata"].(M)
		network, _ := meta["network"].(string)
		if network != "tcp" && network != "udp" {
			network = "other"
		}
		path := "unknown"
		if chain, ok := conn["chains"].([]any); ok && len(chain) > 0 {
			path = "proxy"
			if chain[0] == "DIRECT" {
				path = "direct"
			} else if chain[0] == "REJECT" {
				path = "reject"
			}
		}
		counts[service(meta)+" / "+network+" / "+path]++
	}
	return counts
}

// Build an allowlisted snapshot, never a passthrough to the controller.
func report() M { return reportDetails(false) }
func reportDetails(named bool) M {
	var all M
	active := state.Profiles[state.Active]
	d := M{"app": appVersion, "time": time.Now().UTC(), "gateway": gatewayStatus(), "packets": gatewayCounters(), "profiles": len(state.Profiles), "coreRSS": coreRSS(), "running": child != nil && !childExited(), "localRules": 0}
	for _, line := range active.Rules {
		if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "#") {
			d["localRules"] = d["localRules"].(int) + 1
		}
	}
	if state.Active != "" {
		d["strategy"] = strategy(active)
	}
	d["namedRoutes"] = named
	d["tests"] = M{}
	for name, result := range probes {
		r := M{}
		for k, v := range result {
			if named || k != "route" {
				r[k] = v
			}
		}
		d["tests"].(M)[name] = r
	}
	for _, part := range []string{"configs", "connections", "proxies", "rules"} {
		if child == nil {
			break
		}
		v, e := api("GET", "/"+part, "")
		if e != nil {
			d[part+"Unavailable"] = true
			continue
		}
		m, _ := v.(M)
		switch part {
		case "configs":
			if enabled, ok := m["sniffing"].(bool); ok {
				d["sniffing"] = enabled
			}
			switch m["mode"] {
			case "global", "rule", "direct":
				d["mode"] = m["mode"]
			}
		case "connections":
			cc, _ := m["connections"].([]any)
			if named {
				d["connectionRoutes"] = connectionRoutes(cc)
				d["routesTruncated"] = len(cc) > 300
			}
			d["services"] = activeStats(cc, named)
			d["flows"] = flowCounts(cc)
			d["connections"] = len(cc)
		case "proxies":
			all, _ = m["proxies"].(M)
			g, _ := all["FCX"].(M)
			pool, _ := all["FASTEST"].(M)
			nodes, _ := pool["all"].([]any)
			d["poolSize"] = len(nodes)
			if g != nil {
				d["automatic"] = g["now"] == "FASTEST"
			}
		case "rules":
			rules, _ := m["rules"].([]any)
			d["rules"] = len(rules)
			if len(rules) > 0 {
				last, _ := rules[len(rules)-1].(M)
				d["matchFCX"] = last["type"] == "Match" && last["proxy"] == "FCX"
			}
		}
	}
	if named {
		routing(d, all)
	}
	return d
}

package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"
)

//go:embed web/*
var files embed.FS
var sessions = map[string]time.Time{}
var attempts []time.Time
var validID = regexp.MustCompile("^[a-zA-Z0-9-]{1,80}$")

type Input struct {
	Action, Password, Token, Name, Value string
	Profile                              Profile
	Backup                               map[string]Profile
}

func setupPath() string { return env("APP_SETUP_TOKEN_FILE", dir+"/setup-token") }
func authenticate(w http.ResponseWriter, r *http.Request, q Input) (any, error) {
	now := time.Now()
	for len(attempts) > 0 && now.Sub(attempts[0]) > time.Minute {
		attempts = attempts[1:]
	}
	if len(attempts) >= 8 {
		return nil, errors.New("rate limit")
	}
	attempts = append(attempts, now)
	denied := errors.New("access denied")
	if state.Hash == "" {
		b, e := os.ReadFile(setupPath())
		s := strings.TrimSpace(string(b))
		if e != nil || len(s) < 20 || subtle.ConstantTimeCompare([]byte(q.Token), []byte(s)) != 1 || len(q.Password) < 12 {
			return nil, denied
		}
		h, e := bcrypt.GenerateFromPassword([]byte(q.Password), 12)
		if e != nil {
			return nil, denied
		}
		next := copyState()
		next.Hash = string(h)
		if e = save(next); e != nil {
			return nil, e
		}
		if os.Getenv("APP_SETUP_TOKEN_FILE") == "" {
			os.Remove(setupPath())
		}
	} else if bcrypt.CompareHashAndPassword([]byte(state.Hash), []byte(q.Password)) != nil {
		return nil, denied
	}
	id := token()
	for k, v := range sessions {
		if now.After(v) {
			delete(sessions, k)
		}
	}
	if len(sessions) >= 32 {
		sessions = map[string]time.Time{}
	}
	sessions[id] = now.Add(8 * time.Hour)
	http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	return M{}, nil
}
func diagnostic() M {
	d := M{"gateway": gatewayStatus(), "arch": systemInfo()["arch"], "pid": os.Getpid()}
	for _, k := range []string{"/dev/net/tun", "/proc/net/ip_tables_names", "/proc/net/fib_rules", "/proc/net/netfilter", "/usr/sbin/iptables", "/usr/sbin/nft"} {
		_, e := os.Stat(k)
		d[k] = e == nil
	}
	for _, path := range []string{"/proc/self/status", "/proc/sys/net/ipv4/ip_forward", "/proc/self/stat"} {
		b, _ := os.ReadFile(path)
		if strings.HasSuffix(path, "status") {
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "CapEff:") {
					n, _ := strconv.ParseUint(strings.TrimSpace(l[7:]), 16, 64)
					d["NET_ADMIN"] = n&4096 != 0
				}
				if strings.HasPrefix(l, "VmRSS:") {
					d["RSS"] = strings.TrimSpace(l[6:])
				}
			}
		} else if strings.HasSuffix(path, "forward") {
			d["forward"] = strings.TrimSpace(string(b))
		} else if f := strings.Fields(string(b)); len(f) > 14 {
			d["cpuTicks"] = f[13:15]
		}
	}
	return d
}

// Invalidated with state under mu. Status polling must not reparse every subscription.
var statusStrategies map[string]string

func action(q Input) (any, error) {
	s := copyState()
	p, exists := s.Profiles[q.Name]
	bad := errors.New("invalid action or profile")
	switch q.Action {
	case "services":
		return serviceView(), nil
	case "probe-service":
		return probeService(q.Name, q.Value)
	case "issue-routes":
		return diagnosticAccess(true, true), nil
	case "issue-diagnostics":
		return diagnosticAccess(true), nil
	case "revoke-diagnostics":
		return diagnosticAccess(false), nil
	case "diagnostics":
		return report(), nil
	case "status":
		list := map[string]Profile{}
		if statusStrategies == nil {
			statusStrategies = make(map[string]string, len(s.Profiles))
			for k, v := range s.Profiles {
				statusStrategies[k] = strategy(v)
			}
		}
		for k, v := range s.Profiles {
			v.Strategy = statusStrategies[k]
			v.Raw = ""
			v.Headers = nil
			v.Override = ""
			v.Rules = nil
			if v.URL != "" {
				v.URL = "***"
			}
			list[k] = v
		}
		d := M{"diagnosticExpiry": diagnosticExpiry(), "canImport": canImport(), "active": s.Active, "profiles": list, "running": child != nil, "uptime": int(time.Since(started).Seconds()), "app": appVersion, "diagnostics": diagnostic()}
		if child != nil {
			for _, k := range []string{"version", "configs", "connections"} {
				v, e := api("GET", "/"+k, "")
				if e != nil {
					continue
				}
				if m, ok := v.(M); ok {
					switch k {
					case "configs":
						d["mode"] = m["mode"]
						d["mixed"] = m["mixed-port"]
					case "connections":
						if c, ok := m["connections"].([]any); ok {
							d["count"] = len(c)
						}
						d["up"] = m["uploadTotal"]
						d["down"] = m["downloadTotal"]
					default:
						d[k] = m
					}
				}
			}
		}
		if child != nil {
			d["memory"] = M{"inuse": coreRSS()}
			active := s.Profiles[s.Active]
			active.Strategy = statusStrategies[s.Active]
			selectedProxy(d, active)
		}
		return d, nil
	case "import-legacy":
		return M{}, importLegacy(transport)
	case "validate":
		_, e := candidateCheck(s, q.Profile)
		return M{}, e
	case "logs":
		return events, nil
	case "strategy":
		if !exists {
			return nil, bad
		}
		p.Strategy = q.Value
		return M{}, update(p, false)
	case "save":
		return M{}, update(q.Profile, q.Profile.URL != "" && q.Profile.Raw == "")
	case "get":
		if exists {
			return p, nil
		}
	case "refresh":
		if exists && p.URL != "" {
			return M{}, update(p, true)
		}
	case "activate":
		if exists {
			s.Active = q.Name
			return M{}, apply(s, true)
		}
	case "delete":
		if exists && s.Active != q.Name {
			delete(s.Profiles, q.Name)
			if shared(p) && shared(s.Profiles[s.Active]) {
				return M{}, apply(s, wanted)
			}
			return M{}, save(s)
		}
	case "runtime":
		if exists {
			candidate, e := pooled(s, p)
			if e != nil {
				return nil, e
			}
			b, e := render(candidate, true)
			return string(b), e
		}
	case "reset-hwid":
		s.HWID = strings.ToUpper(token()[:16])
		return M{}, save(s)
	case "backup":
		return s.Profiles, nil
	case "restore":
		if len(q.Backup) > 0 {
			for k, v := range q.Backup {
				if k != v.Name || k == "" {
					return nil, bad
				}
				s.Profiles[k] = v
			}
			for _, v := range q.Backup {
				if _, e := candidateCheck(s, v); e != nil {
					return nil, e
				}
			}
			if s.Active != "" {
				return M{}, apply(s, wanted)
			}
			return M{}, save(s)
		}
	case "stop":
		wanted = false
		stop()
		return M{}, nil
	case "start", "restart":
		if s.Active != "" {
			return M{}, apply(s, true)
		}
	case "mode":
		if q.Value == "rule" || q.Value == "global" || q.Value == "direct" {
			p = s.Profiles[s.Active]
			if p.Name == "" {
				return nil, bad
			}
			o := M{}
			if p.Override != "" {
				var e error
				o, e = parse(p.Override)
				if e != nil {
					return nil, e
				}
			}
			o["mode"] = q.Value
			b, _ := json.Marshal(o)
			p.Override = string(b)
			return M{}, update(p, false)
		}
	case "proxies":
		v, e := api("GET", "/proxies", "")
		if e != nil {
			return nil, e
		}
		effective, e := pooled(s, s.Profiles[s.Active])
		if e != nil {
			return nil, e
		}
		raw, _ := parse(effective.Raw)
		desc := M{}
		global := false
		for _, k := range []string{"proxies", "proxy-groups"} {
			items, _ := raw[k].([]any)
			for _, item := range items {
				m, _ := item.(M)
				name, _ := m["name"].(string)
				for _, key := range []string{"serverDescription", "server-description", "groupDescription"} {
					if t, ok := m[key].(string); ok && strings.TrimSpace(t) != "" {
						desc[name] = strings.TrimSpace(t)
						break
					}
				}
				if name == "GLOBAL" && k == "proxy-groups" {
					global = strings.EqualFold(strings.TrimSpace(fmt.Sprint(m["flclashx-override"])), "true")
				}
			}
		}
		return M{"data": v, "descriptions": desc, "global": global}, nil
	case "connections", "rules", "providers/proxies", "providers/rules":
		return api("GET", "/"+q.Action, "")
	case "close":
		if q.Name == "" || validID.MatchString(q.Name) {
			path := "/connections"
			if q.Name != "" {
				path += "/" + q.Name
			}
			return api("DELETE", path, "")
		}
	case "dns":
		return api("GET", "/dns/query?name="+url.QueryEscape(q.Name)+"&type=A", "")
	case "select", "delay", "provider":
		if q.Name == "" || q.Name == "." || q.Name == ".." || strings.ContainsAny(q.Name, "/\\") {
			return nil, bad
		}
		name := url.PathEscape(q.Name)
		if q.Action == "delay" {
			return api("GET", "/proxies/"+name+"/delay?timeout=4000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204", "")
		}
		if q.Action == "provider" && (q.Value == "rules" || q.Value == "proxies") {
			return api("PUT", "/providers/"+q.Value+"/"+name, "")
		}
		if q.Action == "select" {
			b, _ := json.Marshal(M{"name": q.Value})
			return api("PUT", "/proxies/"+name, string(b))
		}
	}
	return nil, bad
}

var slots = make(chan struct{}, 12)

func handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/api/v1/diagnostics" {
		diagnosticHTTP(w, r)
		return
	}
	if r.URL.Path != "/api" {
		http.FileServerFS(files).ServeHTTP(w, r)
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		http.Error(w, "busy", 429)
		return
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if r.Method != "POST" || r.Header.Get("X-Router") != "1" || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != scheme+"://"+r.Host {
		http.Error(w, "forbidden", 403)
		return
	}
	var q Input
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&q) != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	mu.Lock()
	defer mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	c, _ := r.Cookie("session")
	ok := c != nil && time.Now().Before(sessions[c.Value])
	var v any
	var e error
	switch {
	case q.Action == "session":
		info := systemInfo()
		info["ok"] = ok
		v = info
	case q.Action == "login":
		v, e = authenticate(w, r, q)
	case !ok:
		w.WriteHeader(401)
		v = M{"error": "login required"}
	case q.Action == "logout":
		delete(sessions, c.Value)
		v = M{}
	default:
		v, e = action(q)
	}
	if e != nil {
		w.WriteHeader(400)
		v = M{"error": e.Error()}
	}
	json.NewEncoder(w).Encode(v)
}
func main() {
	syscall.Umask(0077)
	if e := validateEnv(); e != nil {
		panic(e)
	}
	if e := initState(); e != nil {
		panic(e)
	}
	if state.Hash == "" && os.Getenv("APP_SETUP_TOKEN_FILE") == "" {
		if _, e := os.Stat(setupPath()); os.IsNotExist(e) {
			if atomic(setupPath(), []byte(token())) != nil {
				panic("setup failed")
			}
		}
	}
	if transparent() {
		if e := installGateway(); e != nil {
			gatewayError = e.Error()
			logEvent(gatewayError)
		}
	}
	if state.Active != "" && env("MIHOMO_AUTO_START", "true") == "true" {
		if apply(copyState(), true) != nil {
			logEvent("startup failed")
		}
	}
	go supervise()
	go schedule()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	srv := &http.Server{Addr: env("APP_HTTP_ADDR", "0.0.0.0:8080"), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			r.URL.Path = "/web/"
		}
		handler(w, r)
	}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 45 * time.Second}
	go func() {
		var e error
		if env("APP_TLS_ENABLED", "false") == "true" {
			e = srv.ListenAndServeTLS(dir+"/certificates/tls.crt", dir+"/certificates/tls.key")
		} else {
			e = srv.ListenAndServe()
		}
		if e != http.ErrServerClosed {
			fmt.Println("HTTP startup failed")
			cancel()
		}
	}()
	<-ctx.Done()
	shutdown, end := context.WithTimeout(context.Background(), 5*time.Second)
	defer end()
	srv.Shutdown(shutdown)
	mu.Lock()
	wanted = false
	stop()
	mu.Unlock()
}

// Prefer the group named by the panel. GLOBAL is meaningful only in global mode.
func selectedProxy(d M, p Profile) {
	if d["mode"] == "direct" {
		d["selected"] = "DIRECT"
		return
	}
	group := p.Meta["flclashx-serverinfo"]
	if strategy(p) != "original" {
		group = "FCX"
	}
	if d["mode"] == "global" {
		group = "GLOBAL"
	}
	if group == "" {
		src, _ := parse(p.Raw)
		items, _ := src["proxy-groups"].([]any)
		for _, v := range items {
			g, _ := v.(M)
			name, _ := g["name"].(string)
			if name != "" && name != "GLOBAL" {
				group = name
				break
			}
		}
	}
	if group == "" {
		return
	}
	data, e := api("GET", "/proxies", "")
	if e != nil {
		return
	}
	result, _ := data.(M)
	proxies, _ := result["proxies"].(M)
	for i := 0; i < 8; i++ {
		proxy, ok := proxies[group].(M)
		if !ok {
			return
		}
		next, _ := proxy["now"].(string)
		if next != "" {
			group = next
			continue
		}
		d["selected"] = group
		history, _ := proxy["history"].([]any)
		if len(history) > 0 {
			last, _ := history[len(history)-1].(M)
			d["delay"] = last["delay"]
		}
		return
	}
}

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	yaml "go.yaml.in/yaml/v3"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type M = map[string]any

const appVersion = "0.1.0-fcx4"

var mu sync.Mutex
var dir, controller, secret, bin string
var child *exec.Cmd
var exited chan struct{}
var wanted bool
var failures int
var retry time.Time
var events []string
var started = time.Now()

func logEvent(s string) {
	if env("APP_LOG_LEVEL", "info") != "info" && !strings.Contains(s, "failed") && s != "rollback" {
		return
	}
	events = append(events, time.Now().Format(time.RFC3339)+" "+s)
	if len(events) > 128 {
		events = events[1:]
	}
}
func token() string { b := make([]byte, 32); rand.Read(b); return hex.EncodeToString(b) }
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func port(k, d string) int {
	v, e := strconv.Atoi(env(k, d))
	if e != nil || v < 0 || v > 65535 {
		panic(k)
	}
	return v
}
func api(method, path, body string) (any, error) {
	if child == nil || childExited() {
		return nil, errors.New("Controller offline")
	}
	return controllerRequest(method, path, body)
}
func controllerRequest(method, path, body string) (any, error) {
	req, e := http.NewRequest(method, "http://"+controller+path, strings.NewReader(body))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	res, e := (&http.Client{Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e != nil {
		return nil, errors.New("Controller offline")
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return nil, fmt.Errorf("Controller HTTP %d", res.StatusCode)
	}
	if res.StatusCode == 204 {
		return M{}, nil
	}
	var a any
	e = json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&a)
	return a, e
}
func atomic(path string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".next")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func stop() {
	probes = map[string]M{}
	c := child
	child = nil
	if c != nil {
		c.Process.Signal(os.Interrupt)
		timer := time.AfterFunc(3*time.Second, func() { c.Process.Kill() })
		<-exited
		timer.Stop()
		logEvent("Mihomo stopped")
	}
}
func run() error {
	if transparent() && !gatewayConfigured {
		return errors.New("TPROXY unavailable: check diagnostics")
	}
	listener, err := net.Listen("tcp", controller)
	if err != nil {
		return errors.New("controller port unavailable")
	}
	listener.Close()
	c := exec.Command(bin, "-d", dir+"/runtime", "-f", dir+"/runtime/live.yaml")
	c.Env = []string{"HOME=" + dir + "/runtime", "PATH=/usr/bin:/bin"}
	if e := c.Start(); e != nil {
		return e
	}
	child = c
	done := make(chan struct{})
	exited = done
	go func() { c.Wait(); close(done) }()
	for i := 0; i < 40; i++ {
		select {
		case <-done:
			child = nil
			return errors.New("Mihomo exited")
		case <-time.After(75 * time.Millisecond):
		}
		if _, e := api("GET", "/version", ""); e == nil {
			if _, e = api("GET", "/configs", ""); e == nil {
				if transparent() && !gatewaySockets() {
					continue
				}
				logEvent("Mihomo online")
				return nil
			}
		}
	}
	stop()
	return errors.New("Mihomo unavailable")
}
func childExited() bool {
	select {
	case <-exited:
		return true
	default:
		return false
	}
}
func supervise() {
	for range time.Tick(3 * time.Second) {
		mu.Lock()
		if wanted && (child != nil || failures < 5) && time.Now().After(retry) {
			if child != nil {
				if _, e := api("GET", "/version", ""); e != nil || childExited() {
					stop()
				}
			}
			if child == nil && failures < 5 {
				failures++
				retry = time.Now().Add(time.Second << failures)
				if run() != nil {
					logEvent("restart failed")
				}
			} else if child != nil && time.Since(retry) > time.Minute {
				failures = 0
			}
		}
		mu.Unlock()
	}
}

type Profile struct {
	Strategy                     string
	Name, URL, Raw, Override, UA string
	Headers, Meta                map[string]string
	Rules                        []string
	Hours                        int
	Last, Next                   int64
	History                      []string
}
type State struct {
	Schema             int
	Hash, HWID, Active string
	Profiles           map[string]Profile
}

var state State

func save(s State) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if e = atomic(dir+"/state.json", b); e == nil {
		state = s
		statusStrategies = nil
	}
	return e
}
func copyState() State {
	s := state
	s.Profiles = map[string]Profile{}
	for k, v := range state.Profiles {
		s.Profiles[k] = v
	}
	return s
}
func parse(raw string) (M, error) {
	var m M
	if len(raw) > 2<<20 {
		return nil, errors.New("2 MiB limit")
	}
	e := yaml.Unmarshal([]byte(raw), &m)
	if e != nil || len(m) == 0 {
		line := ""
		if e != nil {
			parts := strings.Split(e.Error(), ":")
			if len(parts) > 2 && strings.HasPrefix(parts[1], " line ") {
				line = parts[1]
			}
		}
		return nil, errors.New("YAML invalid" + line)
	}
	return m, nil
}
func render(p Profile, redact bool) ([]byte, error) {
	src, e := parse(p.Raw)
	if e != nil {
		return nil, e
	}
	out := M{"mode": "rule", "log-level": "warning", "dns": M{"enable": true, "nameserver": []any{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"}}}
	for _, k := range strings.Fields("proxies proxy-groups rules sub-rules mode ipv6 unified-delay tcp-concurrent") {
		if v, ok := src[k]; ok {
			out[k] = v
		}
	}
	if e := inlineProviders(out, src); e != nil {
		return nil, e
	}
	if out["rules"] == nil && out["proxies"] == nil && out["proxy-providers"] == nil {
		return nil, errors.New("rules or proxies required")
	}
	if transparent() {
		out["sniffer"] = sniffDefaults()
	}
	if p.Override != "" {
		o, e := parse(p.Override)
		if e != nil {
			return nil, e
		}
		for k, v := range o {
			switch k {
			case "dns", "hosts", "sniffer", "mode", "log-level", "ipv6", "unified-delay", "tcp-concurrent", "find-process-mode", "keep-alive-interval", "keep-alive-idle", "proxy-groups", "proxies", "rules":
				out[k] = v
			default:
				return nil, errors.New("override key denied")
			}
		}
	}
	if e := validateOptions(out, "", 0); e != nil {
		return nil, e
	}
	rules, ok := out["rules"].([]any)
	if !ok && out["rules"] != nil {
		return nil, errors.New("rules must be list")
	}
	local := []any{}
	for _, r := range p.Rules {
		if strings.TrimSpace(r) != "" && !strings.HasPrefix(r, "#") {
			local = append(local, r)
		}
	}
	out["rules"] = append(local, rules...)
	dns, ok := out["dns"].(M)
	if !ok || dns["enhanced-mode"] == "fake-ip" {
		return nil, errors.New("DNS requires redir-host")
	}
	for _, key := range []string{"nameserver", "fallback", "default-nameserver", "proxy-server-nameserver"} {
		if list, ok := dns[key].([]any); ok {
			for _, item := range list {
				v := strings.ToLower(fmt.Sprint(item))
				if strings.Contains(v, "127.0.0.1") || strings.Contains(v, "localhost") || strings.Contains(v, "[::1]") || strings.Contains(v, "0.0.0.0") {
					return nil, errors.New("local DNS loop risk")
				}
			}
		}
	}
	dns["listen"] = fmt.Sprintf("0.0.0.0:%d", port("MIHOMO_DNS_PORT", "1053"))
	dns["enhanced-mode"] = "redir-host"
	out["mixed-port"] = port("MIHOMO_MIXED_PORT", "7890")
	out["port"] = port("MIHOMO_HTTP_PORT", "0")
	out["socks-port"] = port("MIHOMO_SOCKS_PORT", "0")
	if e := applyLAN(out); e != nil {
		return nil, e
	}
	if transparent() {
		out["listeners"] = []M{{"name": "fcx-tproxy", "type": "tproxy", "listen": "127.0.0.1", "port": gatewayPort(), "udp": true}}
	}
	out["external-controller"] = controller
	out["secret"] = secret
	if redact {
		out["secret"] = "***"
	}
	out["profile"] = M{"store-selected": true}
	return yaml.Marshal(out)
}
func check(p Profile) ([]byte, error) {
	b, e := render(p, false)
	if e != nil {
		return nil, e
	}
	path := dir + "/runtime/test.yaml"
	if e = atomic(path, b); e != nil {
		return nil, e
	}
	defer os.Remove(path)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bin, "-t", "-d", dir+"/runtime", "-f", path)
	c.Env = []string{"HOME=" + dir + "/runtime", "PATH=/usr/bin:/bin"}
	if c.Run() != nil {
		return nil, errors.New("mihomo -t failed")
	}
	return b, nil
}
func apply(s State, start bool) error {
	b, e := candidateCheck(s, s.Profiles[s.Active])
	if e != nil {
		return e
	}
	path := dir + "/runtime/live.yaml"
	old, _ := os.ReadFile(path)
	running := child != nil
	if len(old) > 0 {
		if e = atomic(dir+"/runtime/previous.yaml", old); e != nil {
			return e
		}
	}
	stop()
	if e = atomic(path, b); e == nil && start {
		e = run()
	}
	if e == nil {
		e = save(s)
	}
	if e != nil {
		stop()
		logEvent("rollback")
		if len(old) > 0 {
			if err := atomic(path, old); err != nil {
				return err
			}
			if running {
				if err := run(); err != nil {
					return err
				}
			}
		} else {
			os.Remove(path)
		}
		return e
	}
	wanted = start
	failures = 0
	retry = time.Time{}
	return nil
}
func initState() error {
	statusStrategies = nil
	dir = env("APP_DATA_DIR", "/data")
	controller = env("MIHOMO_CONTROLLER_ADDR", "127.0.0.1:9090")
	h, p, e := net.SplitHostPort(controller)
	n, _ := strconv.Atoi(p)
	if e != nil || h != "127.0.0.1" || n < 1 || n > 65535 {
		return errors.New("controller address")
	}
	bin = env("MIHOMO_BIN", "/mihomo")
	secret = token()
	if e = os.MkdirAll(dir+"/runtime", 0700); e != nil {
		return e
	}
	b, e := os.ReadFile(dir + "/state.json")
	if os.IsNotExist(e) {
		return save(State{Schema: 1, HWID: strings.ToUpper(token()[:16]), Profiles: map[string]Profile{}})
	}
	if e != nil || json.Unmarshal(b, &state) != nil || state.Schema != 1 || state.HWID == "" || state.Profiles == nil {
		return errors.New("invalid state")
	}
	return nil
}

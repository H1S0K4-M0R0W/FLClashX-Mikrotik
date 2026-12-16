package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAPIProtection(t *testing.T) {
	for _, tc := range []struct {
		header, origin string
		code           int
	}{{"", "", 403}, {"1", "https://other.invalid", 403}, {"1", "", 401}} {
		r := httptest.NewRequest(http.MethodPost, "http://localhost/api", strings.NewReader(`{"Action":"status"}`))
		r.Header.Set("X-Router", tc.header)
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != tc.code {
			t.Fatal(w.Code)
		}
	}
}
func TestSafety(t *testing.T) {
	for _, raw := range []string{"proxy-providers: {x: {type: file, path: ../../state.json}}", "rule-providers: {x: {type: http, url: https://localhost}}", "proxies: [{type: ssh, private-key-path: /data/state.json}]"} {
		if _, e := render(Profile{Raw: raw}, false); e == nil {
			t.Fatal("unsafe input")
		}
	}
	t.Setenv("MIHOMO_MIXED_PORT", "8080")
	if validateEnv() == nil {
		t.Fatal("conflict")
	}
}
func native(t *testing.T) {
	t.Helper()
	if os.Getenv("MIHOMO_BIN") == "" {
		t.Skip("MIHOMO_BIN required")
	}
	wanted = false
	t.Setenv("APP_DATA_DIR", t.TempDir())
	t.Setenv("MIHOMO_CONTROLLER_ADDR", "127.0.0.1:29090")
	t.Setenv("MIHOMO_MIXED_PORT", "27890")
	t.Setenv("MIHOMO_DNS_PORT", "21053")
	if e := initState(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(stop)
}
func TestProtocols(t *testing.T) {
	native(t)
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	for _, network := range []string{"tcp", "xhttp"} {
		raw := fmt.Sprintf("proxies:\n  - name: parser\n    type: vless\n    server: 192.0.2.1\n    port: 443\n    uuid: %s\n    network: %s\n    tls: true\n    servername: example.org\n    client-fingerprint: chrome\n    reality-opts:\n      public-key: %s\n      short-id: '12345678'\nrules: ['MATCH,parser']", token()[:32], network, pub)
		_, e := check(Profile{Raw: raw})
		t.Log(network, "parser", e)
		if network == "tcp" && e != nil {
			t.Fatal(e)
		}
	}
}
func TestRollbackAfterStart(t *testing.T) {
	native(t)
	p := Profile{Name: "working", Raw: "rules: ['MATCH,DIRECT']"}
	if e := update(p, false); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(dir + "/runtime/live.yaml")
	path := filepath.Join(dir, "fake")
	script := "#!/bin/sh\nif [ \"$1\" = -d ] && [ ! -e \"$HOME/failed\" ]; then : > \"$HOME/failed\"; exit 1; fi\nexec \"" + bin + "\" \"$@\"\n"
	if e := os.WriteFile(path, []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	bin = path
	p.Raw = "rules: ['MATCH,REJECT']"
	if update(p, false) == nil {
		t.Fatalf("expected failure %v %v %v %v", child.Args, events, os.Getenv("MIHOMO_AUTO_START"), wanted)
	}
	after, _ := os.ReadFile(dir + "/runtime/live.yaml")
	if string(before) != string(after) || state.Profiles[p.Name].Raw == p.Raw {
		t.Fatal("rollback")
	}
	if _, e := api("GET", "/version", ""); e != nil {
		t.Fatal(e)
	}
}
func TestInline(t *testing.T) {
	native(t)
	_, e := check(Profile{Raw: "rule-providers:\n  domains:\n    type: inline\n    behavior: domain\n    payload: ['example.org']\nrules: ['RULE-SET,domains,DIRECT','MATCH,REJECT']"})
	if e != nil {
		t.Fatal(e)
	}
}
func TestScheduleChanges(t *testing.T) {
	p := Profile{URL: "https://example.org", Hours: -1, Next: 1}
	nextUpdate(&p, time.Now())
	if p.Next != 0 {
		t.Fatal()
	}
}

func TestSubscriptionErrors(t *testing.T) {
	for _, status := range []int{401, 403, 404, 429, 500, 503} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		p := Profile{Raw: "unchanged", URL: srv.URL + "/sensitive-path"}
		e := fetch(&p, "test", srv.Client().Transport)
		srv.Close()
		if e == nil || e.Error() != fmt.Sprintf("HTTP %d", status) || p.Raw != "unchanged" {
			t.Fatal(status, e)
		}
	}
}

package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReadOnlyReport(t *testing.T) {
	native(t)
	defer diagnosticAccess(false)
	call := func(method, key string, expect int) {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/diagnostics", nil)
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != expect || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status %d", w.Code)
		}
		if strings.Contains(w.Body.String(), state.HWID) || (key != "" && strings.Contains(w.Body.String(), key)) {
			t.Fatal("secret in report")
		}
	}
	call("GET", "", 401)
	old := diagnosticAccess(true)["token"].(string)
	key := diagnosticAccess(true)["token"].(string)
	call("GET", old, 401)
	call("POST", key, 405)
	call("GET", key, 200)
	call("GET", key, 429)
	access.Lock()
	access.expires = time.Now().Add(-time.Minute)
	access.Unlock()
	call("GET", key, 401)
	key = diagnosticAccess(true)["token"].(string)
	diagnosticAccess(false)
	call("GET", key, 401)
}
func TestFlowPrivacy(t *testing.T) {
	for name, want := range map[string]string{"WWW.YouTube.com.": "YouTube", "notopenai.com": "other", "x.com.example.org": "other", "api.openai.com": "OpenAI"} {
		if service(M{"sniffHost": name}) != want {
			t.Fatal(name)
		}
	}
}
func TestArbitraryPool(t *testing.T) {
	native(t)
	t.Setenv("MIHOMO_NETWORK_MODE", "tproxy")
	t.Setenv("MIHOMO_FASTEST_PROFILES", "SUB1,SUB2")
	p := Profile{Name: "Demo-West", Raw: "proxies: [{name: lab, type: socks5, server: 192.0.2.1, port: 1080}]\nrules: ['MATCH,DIRECT']"}
	if strategy(p) != "auto" {
		t.Fatal("default strategy")
	}
	s := State{Profiles: map[string]Profile{}}
	for _, name := range []string{"North", "West", "East"} {
		q := p
		q.Name = name
		q.Strategy = "pool"
		s.Profiles[name] = q
	}
	b, e := candidateCheck(s, p)
	if e != nil || strings.Contains(string(b), "North · lab") || strings.Contains(string(b), "MATCH,DIRECT") {
		t.Fatal("auto", e)
	}
	p.Strategy = "pool"
	b, e = candidateCheck(s, p)
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"North", "West", "East", "Demo-West"} {
		if !strings.Contains(string(b), name+" · lab") {
			t.Fatal(name)
		}
	}
	p.Strategy = "original"
	q, e := pooled(s, p)
	if e != nil || q.Raw != p.Raw {
		t.Fatal("original")
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSubscription(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hwid") != "test" || r.Header.Get("X-Device-Os") != "Linux" {
			t.Error("identity")
		}
		w.Header().Set("flclashx-servicename", "base64:SGVsbG8=")
		w.Header().Set("subscription-userinfo", "upload=12.3; total=50")
		w.Header().Set("profile-update-interval", "3")
		switch r.URL.Path {
		case "/blocked":
			w.Header().Set("x-hwid-max-devices-reached", "true")
		case "/bad":
			w.Write([]byte("["))
			return
		case "/redirect":
			http.Redirect(w, r, "https://example.org", 302)
			return
		}
		w.Write([]byte("rules: [MATCH]"))
	}))
	defer srv.Close()
	for _, path := range []string{"", "/blocked", "/bad", "/redirect"} {
		p := Profile{URL: srv.URL + path}
		e := fetch(&p, "test", srv.Client().Transport)
		if (e == nil) != (path == "") {
			t.Fatal(path, e)
		}
		if path == "" {
			record(&p, nil)
			if p.Meta["upload"] != "12" || p.Meta["flclashx-servicename"] != "Hello" || p.Next-p.Last != 10800 {
				t.Fatal(p.Meta)
			}
		}
	}
}
func TestLimits(t *testing.T) {
	for _, v := range []string{"127.0.0.1", "::ffff:10.0.0.1", "169.254.169.254", "::1"} {
		if public(netip.MustParseAddr(v)) {
			t.Fatal(v)
		}
	}
	b, e := render(Profile{Raw: "rules: ['MATCH,DIRECT']\nexternal-controller: evil\nlisteners: []", Override: "mode: direct", Rules: []string{"DOMAIN,example.org,REJECT"}}, true)
	if e != nil || strings.Contains(string(b), "evil") || !strings.Contains(string(b), "mode: direct") || strings.Index(string(b), "DOMAIN") > strings.Index(string(b), "MATCH") {
		t.Fatal(e)
	}
}
func TestPersistence(t *testing.T) {
	t.Setenv("APP_DATA_DIR", t.TempDir())
	t.Setenv("MIHOMO_CONTROLLER_ADDR", "127.0.0.1:29090")
	t.Setenv("MIHOMO_MIXED_PORT", "27890")
	t.Setenv("MIHOMO_DNS_PORT", "21053")
	if initState() != nil {
		t.Fatal()
	}
	id := state.HWID
	if initState() != nil || state.HWID != id || len(id) != 16 {
		t.Fatal()
	}
}
func TestCore(t *testing.T) {
	if os.Getenv("MIHOMO_BIN") == "" {
		t.Skip("native only")
	}
	t.Setenv("APP_DATA_DIR", t.TempDir())
	t.Setenv("MIHOMO_CONTROLLER_ADDR", "127.0.0.1:29090")
	t.Setenv("MIHOMO_MIXED_PORT", "27890")
	t.Setenv("MIHOMO_DNS_PORT", "21053")
	if e := initState(); e != nil {
		t.Fatal(e)
	}
	defer stop()
	p := Profile{Name: "one", Raw: "rules: ['MATCH,DIRECT']"}
	if e := update(p, false); e != nil {
		t.Fatal(e)
	}
	p.Raw = "rules: ['UNKNOWN,test']"
	if update(p, false) == nil || state.Profiles["one"].Raw == p.Raw {
		t.Fatal("rollback")
	}
	child.Process.Kill()
	stop()
	if e := run(); e != nil {
		t.Fatal(e)
	}
	time.Sleep(time.Millisecond)
}

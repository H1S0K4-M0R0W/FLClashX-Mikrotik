package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLegacyImport(t *testing.T) {
	native(t)
	t.Setenv("MIHOMO_AUTO_START", "false")
	t.Setenv("MIHOMO_FASTEST_PROFILES", "SUB1,SUB2")
	t.Setenv("PROVIDER_HEADER_SUB2", "User-Agent: lab-test|X-Test=check")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/second" && (r.UserAgent() != "lab-test" || r.Header.Get("X-Test") != "check") {
			t.Error("wrong headers")
		}
		if r.URL.Path == "/second" {
			w.Write([]byte(transportProfile("ws", "ws-opts: {path: /socket}").Raw))
			return
		}
		w.Write([]byte("proxies: [{name: lab, type: socks5, server: 192.0.2.1, port: 1080}]"))
	}))
	defer srv.Close()
	t.Setenv("SUB1", srv.URL)
	t.Setenv("SUB2", srv.URL+"/fail")
	if importLegacy(srv.Client().Transport) == nil || len(state.Profiles) != 0 {
		t.Fatal("partial import")
	}
	t.Setenv("SUB2", srv.URL+"/second")
	if e := importLegacy(srv.Client().Transport); e != nil {
		t.Fatal(e)
	}
	if canImport() || len(state.Profiles) != 2 || state.Profiles["SUB2"].Hours != 6 || state.Active != "SUB1" {
		t.Fatal("bad migration")
	}
}

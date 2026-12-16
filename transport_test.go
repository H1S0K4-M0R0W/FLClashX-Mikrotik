package main

import (
	"fmt"
	"strings"
	"testing"
)

func transportProfile(network, options string) Profile {
	return Profile{Name: "Demo-West", Raw: fmt.Sprintf("proxies:\n  - name: test\n    type: vless\n    server: 192.0.2.1\n    port: 443\n    uuid: %s\n    tls: true\n    network: %s\n    %s\nrules: ['MATCH,test']", token()[:32], network, options)}
}
func TestTransportPaths(t *testing.T) {
	for _, c := range []struct{ network, options string }{{"ws", "ws-opts: {path: /socket}"}, {"xhttp", "xhttp-opts: {path: /transport}"}, {"h2", "h2-opts: {path: /h2}"}, {"http", "http-opts: {path: [/one, /two]}"}} {
		t.Run(c.network, func(t *testing.T) {
			p := transportProfile(c.network, c.options)
			if _, e := render(p, true); e != nil {
				t.Fatal(e)
			}
			native(t)
			if _, e := check(p); e != nil {
				t.Fatal(e)
			}
			t.Setenv("MIHOMO_FASTEST_PROFILES", "SUB1,SUB2")
			p.Name = "SUB1"
			if _, e := candidateCheck(State{}, p); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestOptionRedaction(t *testing.T) {
	for _, s := range []string{"private-key-path: confidential", "ws-opts: {private-key-path: confidential}", "path: confidential", "confidential: {nested: {path: confidential}}", "ws-opts: {path: {private-key-file: confidential}}"} {
		_, e := render(transportProfile("ws", s), false)
		if e == nil || !strings.Contains(e.Error(), "proxies[0]") || strings.Contains(e.Error(), "confidential") {
			t.Fatal("unsafe or unredacted error", e)
		}
	}
}

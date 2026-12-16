package main

import (
	"strings"
	"testing"
)

func TestGatewayConfig(t *testing.T) {
	native(t)
	t.Setenv("MIHOMO_NETWORK_MODE", "tproxy")
	p := Profile{Name: "test", Raw: "listeners: [{type: http, port: 45678}]\nrules: ['MATCH,DIRECT']"}
	b, e := check(p)
	if e != nil || strings.Contains(string(b), "45678") || !strings.Contains(string(b), "15123") {
		t.Fatal("controlled listener", e)
	}
	if e = run(); e == nil {
		stop()
		t.Fatal("started without gateway")
	}
	t.Setenv("MIHOMO_TPROXY_PORT", "8080")
	if validateEnv() == nil {
		t.Fatal("port collision")
	}
	t.Setenv("MIHOMO_TPROXY_PORT", "15123")
	t.Setenv("MIHOMO_TPROXY_INTERFACE", "eth0\n")
	if validateEnv() == nil {
		t.Fatal("invalid interface")
	}
}
func TestFastest(t *testing.T) {
	native(t)
	t.Setenv("MIHOMO_FASTEST_PROFILES", "SUB1,SUB2")
	p := Profile{Name: "SUB1", Raw: "proxies: [{name: node, type: socks5, server: 192.0.2.1, port: 1080}]"}
	q := p
	q.Name = "SUB2"
	s := State{Profiles: map[string]Profile{p.Name: p, q.Name: q}}
	b, e := candidateCheck(s, p)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"SUB1 · node", "SUB2 · node", "MATCH,FCX", "url-test", "empty-fallback: REJECT"} {
		if !strings.Contains(string(b), v) {
			t.Fatal(v)
		}
	}
	q.Raw = "rules: ['MATCH,DIRECT']"
	s.Profiles[q.Name] = q
	if _, e := candidateCheck(s, p); e == nil {
		t.Fatal("invalid pool accepted")
	}
}

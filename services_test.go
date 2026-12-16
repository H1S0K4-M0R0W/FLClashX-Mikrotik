package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestServiceReport(t *testing.T) {
	if len(catalog.Domains) == 0 || len(targets) == 0 {
		t.Fatalf("catalog: %d / %d / %d", len(catalog.Domains), len(telegramNets), len(targets))
	}
	if len(telegramNets) > 0 && service(M{"destinationIP": telegramNets[0].Addr().String()}) != "Telegram" {
		t.Fatal("IP fallback")
	}
	test := []any{M{"metadata": M{"sniffHost": "video.googlevideo.com", "network": "udp", "sourceIP": "192.0.2.1"}, "chains": []any{"Example node", "FASTEST", "FCX"}, "upload": float64(32), "download": float64(64)}}
	redacted, _ := json.Marshal(activeStats(test, false))
	if strings.Contains(string(redacted), "Example node") || strings.Contains(string(redacted), "192.0.2.1") {
		t.Fatal("redaction")
	}
	row := activeStats(test, true)["YouTube"].(M)
	if row["routes"].(map[string]int)["Example node"] != 1 || row["udp"] != 1 || row["download"] != float64(64) {
		t.Fatal("statistics")
	}
	d := M{"mode": "rule", "matchFCX": true}
	routing(d, M{"FASTEST": M{"now": "node1"}, "FCX": M{"now": "node2"}, "node1": M{}, "node2": M{}})
	if d["fastest"] != "node1" || d["selected"] != "node2" {
		t.Fatal("manual selection")
	}
	if _, err := probeService("https://localhost/", "DIRECT"); err == nil {
		t.Fatal("unlisted target")
	}
}
func TestSniffer(t *testing.T) {
	native(t)
	t.Setenv("MIHOMO_NETWORK_MODE", "tproxy")
	p := Profile{Name: "test", Raw: "rules: ['MATCH,DIRECT']"}
	b, e := check(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"HTTP:", "TLS:", "QUIC:", "override-destination: false", "parse-pure-ip: true"} {
		if !strings.Contains(string(b), s) {
			t.Fatal(s)
		}
	}
	p.Override = "sniffer: {enable: false}"
	b, e = check(p)
	if e != nil || strings.Contains(string(b), "parse-pure-ip") {
		t.Fatal("local override", e)
	}
}

func TestLiveServiceLatency(t *testing.T) {
	if os.Getenv("FCX_LIVE_SERVICES") != "1" {
		t.Skip("opt-in external HTTPS checks")
	}
	native(t)
	if err := update(Profile{Name: "lab", Raw: "rules: ['MATCH,DIRECT']"}, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"YouTube", "Gemini"} {
		mu.Lock()
		_, e := probeService(name, "DIRECT")
		mu.Unlock()
		if e != nil {
			t.Fatal(e)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
			result := probes[name]
			mu.Unlock()
			if result["pending"] == true && time.Now().Before(deadline) {
				continue
			}
			if result["ms"] == nil {
				t.Error(name, "measurement failed")
			} else {
				t.Log(name, result["ms"], "ms")
			}
			break
		}
	}
}

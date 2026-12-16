package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func rss(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			return strings.Fields(l)[1]
		}
	}
	return "?"
}
func TestSizes(t *testing.T) {
	if os.Getenv("BENCH") == "" {
		t.Skip()
	}
	t.Setenv("APP_DATA_DIR", t.TempDir())
	t.Setenv("MIHOMO_CONTROLLER_ADDR", "127.0.0.1:29090")
	t.Setenv("MIHOMO_MIXED_PORT", "27890")
	t.Setenv("MIHOMO_DNS_PORT", "21053")
	if e := initState(); e != nil {
		t.Fatal(e)
	}
	defer stop()
	fmt.Println("idle KiB", rss(os.Getpid()))
	for _, n := range []int{10, 100, 500, 1000} {
		var b strings.Builder
		b.WriteString("proxies:\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, " - {name: s%d, type: socks5, server: 192.0.2.1, port: 1080}\n", i)
		}
		b.WriteString("rules: ['MATCH,DIRECT']")
		start := time.Now()
		if e := update(Profile{Name: "bench", Raw: b.String()}, false); e != nil {
			t.Fatal(e)
		}
		ms := time.Since(start).Milliseconds()
		time.Sleep(time.Second)
		fmt.Printf("| %d | %d | %s | %s |\n", n, ms, rss(os.Getpid()), rss(child.Process.Pid))
	}
}

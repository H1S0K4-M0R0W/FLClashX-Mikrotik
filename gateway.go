package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var gatewayError string
var gatewayConfigured bool
var interfacePattern = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$")

func transparent() bool { return os.Getenv("MIHOMO_NETWORK_MODE") == "tproxy" }
func ingress() string   { return env("MIHOMO_TPROXY_INTERFACE", "veth-mh") }
func gatewayPort() int  { return port("MIHOMO_TPROXY_PORT", "15123") }
func gatewayStatus() string {
	if !transparent() {
		return "Explicit Proxy"
	}
	if gatewayError != "" {
		return gatewayError
	}
	if !gatewayConfigured {
		return "TPROXY: setup pending"
	}
	if child == nil || childExited() {
		return "TPROXY: core offline"
	}
	if !gatewaySockets() {
		return "TPROXY: listener unavailable"
	}
	return "TPROXY: TCP + UDP listening · forwarding UNVERIFIED"
}

// Only the dedicated gateway image contains the tools. Never configure a host
// network namespace from a regular native backend process.
func netCommand(path, input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, path, args...)
	c.Stdin = strings.NewReader(input)
	c.Env = []string{"PATH=/sbin:/usr/sbin:/bin:/usr/bin"}
	out, e := c.Output()
	return string(out), e
}
func gatewayRules(iface string, p int) string {
	return fmt.Sprintf(`table ip fcx_gateway {
 chain ingress {
  type filter hook prerouting priority mangle; policy accept;
  iifname != "%s" return
  fib daddr type { local, broadcast, multicast } return
  meta l4proto tcp socket transparent 1 meta mark set 0x123 counter accept
  tcp option mptcp exists counter drop
  meta l4proto tcp meta mark set 0x123 tproxy to 127.0.0.1:%[2]d counter accept
  meta l4proto udp meta mark set 0x123 tproxy to 127.0.0.1:%[2]d counter accept
 }
 chain guard {
  type filter hook forward priority filter; policy drop;
 }
}
`, iface, p)
}
func installGateway() error {
	if os.Getpid() != 1 {
		return errors.New("TPROXY requires isolated container PID 1")
	}
	if _, e := net.InterfaceByName(ingress()); e != nil || ingress() == "lo" {
		return errors.New("TPROXY: VETH missing")
	}
	const ip = "/sbin/ip"
	const nft = "/usr/sbin/nft"
	if _, e := os.Stat(nft); e != nil {
		return errors.New("TPROXY: use gateway image")
	}
	// The forward guard stays active even while the child is stopped. Never
	// flush a shared ruleset or replace a route owned by another service.
	rules := gatewayRules(ingress(), gatewayPort())
	if _, e := netCommand(nft, rules, "-c", "-f", "-"); e != nil {
		return errors.New("TPROXY: nft check failed (NET_ADMIN or kernel modules)")
	}
	if _, e := netCommand(nft, rules, "-f", "-"); e != nil {
		return errors.New("TPROXY: nft install failed")
	}
	if _, e := netCommand(ip, "", "-4", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "100"); e != nil {
		return errors.New("TPROXY: route table 100 unavailable")
	}
	if _, e := netCommand(ip, "", "-4", "rule", "add", "pref", "100", "fwmark", "0x123", "lookup", "100"); e != nil {
		return errors.New("TPROXY: policy rule failed")
	}
	gatewayConfigured = true
	return nil
}
func gatewaySockets() bool {
	addr := fmt.Sprintf("0100007F:%04X", gatewayPort())
	for _, proto := range []string{"tcp", "udp"} {
		data, e := os.ReadFile("/proc/net/" + proto)
		if e != nil {
			return false
		}
		found := false
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) > 9 && f[1] == addr && ((proto == "tcp" && f[3] == "0A") || (proto == "udp" && f[3] == "07")) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func validateGateway(seen map[int]bool) error {
	switch env("MIHOMO_NETWORK_MODE", "explicit") {
	case "explicit":
		return nil
	case "tproxy":
	default:
		return errors.New("MIHOMO_NETWORK_MODE")
	}
	n, e := strconv.Atoi(env("MIHOMO_TPROXY_PORT", "15123"))
	if e != nil || n < 1024 || n > 65535 || seen[n] {
		return errors.New("MIHOMO_TPROXY_PORT")
	}
	if !interfacePattern.MatchString(ingress()) || ingress() == "lo" {
		return errors.New("MIHOMO_TPROXY_INTERFACE")
	}
	return nil
}

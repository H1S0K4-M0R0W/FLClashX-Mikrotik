package main

import (
	"errors"
	"net/netip"
	"os"
	"strings"
)

const defaultLAN = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

// applyLAN runs after profile overrides. An explicitly empty ACL must never
// fall back to the broader default access list.
func applyLAN(out M) error {
	address, ok := os.LookupEnv("MIHOMO_BIND_ADDRESS")
	if !ok {
		address = "0.0.0.0"
	}
	bind, err := netip.ParseAddr(address)
	if err != nil || !bind.Is4() || !(bind.IsUnspecified() || bind.IsLoopback() || bind.IsGlobalUnicast() || bind.IsLinkLocalUnicast()) {
		return errors.New("MIHOMO_BIND_ADDRESS: expected an IPv4 address without port")
	}
	allow, ok := os.LookupEnv("MIHOMO_ALLOW_LAN")
	if !ok {
		allow = "true"
	}
	if allow != "true" && allow != "false" {
		return errors.New("MIHOMO_ALLOW_LAN: expected true or false")
	}
	raw, ok := os.LookupEnv("MIHOMO_LAN_ALLOWED_IPS")
	if !ok {
		raw = defaultLAN
	}
	var networks []string
	for _, entry := range strings.Split(raw, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(entry))
		if err != nil || p.Bits() == 0 || p.Addr().Is4In6() || p != p.Masked() {
			return errors.New("MIHOMO_LAN_ALLOWED_IPS: expected comma-separated network CIDRs without host bits or /0")
		}
		networks = append(networks, p.String())
	}
	out["allow-lan"] = allow == "true"
	out["bind-address"] = bind.String()
	out["lan-allowed-ips"] = networks
	return nil
}

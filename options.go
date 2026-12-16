package main

import (
	"fmt"
	"regexp"
	"strings"
)

// Only network transports can use path. Match the complete schema location,
// including inline proxy provider payloads, independently of nesting depth.
var transportSection = regexp.MustCompile(`^(proxies|proxy-providers\.\*\.payload)\[[0-9]+\]\.(ws-opts|http-opts|h2-opts|xhttp-opts(\.download-settings)?|plugin-opts|tlsmirror-opts)$`)

func networkPath(section string, v any) bool {
	if !transportSection.MatchString(section) {
		return false
	}
	switch x := v.(type) {
	case string:
		return !strings.ContainsAny(x, "\r\n\x00")
	case []any:
		if !strings.HasSuffix(section, ".http-opts") {
			return false
		}
		for _, item := range x {
			if s, ok := item.(string); !ok || strings.ContainsAny(s, "\r\n\x00") {
				return false
			}
		}
		return true
	}
	return false
}

// Error messages may be stored in update history. Never expose dynamic keys,
// profile data, transport paths, or server names.
func validateOptions(v any, section string, depth int) error {
	if depth > 40 {
		return fmt.Errorf("YAML nesting limit at %s", section)
	}
	switch x := v.(type) {
	case M:
		for k, y := range x {
			key := strings.ToLower(k)
			prefix := section
			if prefix != "" {
				prefix += "."
			}
			switch key {
			case "private-key-path", "certificate", "private-key-file", "ca", "ca-str", "client-cert", "client-key", "dialer-proxy-file", "script", "external-ui", "external-controller", "listeners", "tunnels", "tun", "geox-url", "authentication", "skip-auth-prefixes":
				return fmt.Errorf("unsafe option: %s%s", prefix, key)
			case "path":
				if !networkPath(section, y) {
					return fmt.Errorf("unsafe option: %spath", prefix)
				}
				continue
			case "proxies", "proxy-groups", "proxy-providers", "rule-providers", "payload", "rules", "sub-rules", "dns", "sniffer", "hosts", "ws-opts", "http-opts", "h2-opts", "xhttp-opts", "download-settings", "plugin-opts", "tlsmirror-opts", "reality-opts", "grpc-opts":
			default:
				key = "*"
			}
			if section == "proxy-providers" || section == "rule-providers" {
				key = "*"
			}
			if e := validateOptions(y, prefix+key, depth+1); e != nil {
				return e
			}
		}
	case []any:
		for i, item := range x {
			if e := validateOptions(item, fmt.Sprintf("%s[%d]", section, i), depth+1); e != nil {
				return e
			}
		}
	case map[any]any:
		return fmt.Errorf("non-string YAML key at %s", section)
	}
	return nil
}

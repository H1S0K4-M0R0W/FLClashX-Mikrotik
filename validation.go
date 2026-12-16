package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func validateEnv() error {
	if e := applyLAN(M{}); e != nil {
		return e
	}
	if !filepath.IsAbs(env("APP_DATA_DIR", "/data")) {
		return errors.New("absolute APP_DATA_DIR required")
	}
	for _, k := range []string{"APP_TLS_ENABLED", "MIHOMO_AUTO_START"} {
		switch os.Getenv(k) {
		case "", "true", "false":
		default:
			return errors.New(k)
		}
	}
	switch env("APP_LANGUAGE", "ru") {
	case "ru", "en":
	default:
		return errors.New("APP_LANGUAGE")
	}
	switch env("APP_LOG_LEVEL", "info") {
	case "info", "warning", "error":
	default:
		return errors.New("APP_LOG_LEVEL")
	}
	if _, e := time.LoadLocation(env("TZ", "Europe/Moscow")); e != nil {
		return errors.New("TZ")
	}
	seen := map[int]bool{}
	for _, addr := range []string{env("APP_HTTP_ADDR", "0.0.0.0:8080"), env("MIHOMO_CONTROLLER_ADDR", "127.0.0.1:9090")} {
		_, p, e := net.SplitHostPort(addr)
		n, err := strconv.Atoi(p)
		if e != nil || err != nil || n < 1 || n > 65535 || seen[n] {
			return errors.New("invalid or conflicting address")
		}
		seen[n] = true
	}
	for k, d := range map[string]string{"MIHOMO_MIXED_PORT": "7890", "MIHOMO_DNS_PORT": "1053", "MIHOMO_HTTP_PORT": "0", "MIHOMO_SOCKS_PORT": "0"} {
		n, e := strconv.Atoi(env(k, d))
		if e != nil || n < 0 || n > 65535 || n == 0 && k == "MIHOMO_DNS_PORT" || seen[n] {
			return errors.New(k)
		}
		if n != 0 {
			seen[n] = true
		}
	}
	if e := validateFastest(); e != nil {
		return e
	}
	return validateGateway(seen)
}
func kernelVersion() string {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(b))
}
func systemInfo() M {
	return M{"arch": runtime.GOARCH, "language": env("APP_LANGUAGE", "ru"), "setup": state.Hash == ""}
}
func inlineProviders(out M, src M) error {
	for _, k := range []string{"proxy-providers", "rule-providers"} {
		v, ok := src[k]
		if !ok {
			continue
		}
		providers, ok := v.(M)
		if !ok {
			return errors.New("provider map required")
		}
		for _, raw := range providers {
			provider, ok := raw.(M)
			if !ok || provider["type"] != "inline" {
				return errors.New("only inline providers permitted")
			}
			for key := range provider {
				switch key {
				case "type", "payload", "behavior", "format":
				default:
					return errors.New("unsupported provider field")
				}
			}
		}
		out[k] = providers
	}
	return nil
}

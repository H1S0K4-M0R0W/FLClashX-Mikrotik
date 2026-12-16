package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"

	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, s := range strings.Fields("100.64.0.0/10 0.0.0.0/8 192.0.0.0/24 198.18.0.0/15 240.0.0.0/4 64:ff9b::/96 2001::/32 2002::/16") {
		if netip.MustParsePrefix(s).Contains(ip) {
			return false
		}
	}
	return true
}

var transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 65536, DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
	h, p, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	if e != nil {
		return nil, e
	}
	for _, ip := range ips {
		if public(ip) {
			return (&net.Dialer{Timeout: 6 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), p))
		}
	}
	return nil, errors.New("private address denied")
}}

func decode(s string) string {
	s = strings.TrimSpace(s)
	v := strings.TrimRight(strings.TrimPrefix(s, "base64:"), "=")
	if b, e := base64.RawStdEncoding.DecodeString(v); e == nil && utf8.Valid(b) && len(b) > 0 {
		return strings.TrimSpace(string(b))
	}
	return s
}
func fetch(p *Profile, id string, tr http.RoundTripper) error {
	req, e := http.NewRequest("GET", p.URL, nil)
	if e != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Hostname() == "" {
		return errors.New("HTTPS URL required")
	}
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	ua := p.UA
	if ua == "" {
		ua = "FlClashX-Router/0.1.0"
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("x-hwid", id)
	req.Header.Set("x-device-os", "Linux")
	if v := kernelVersion(); v != "" {
		req.Header.Set("x-ver-os", v)
	}
	req.Header.Set("x-device-model", "FlClashX Router")
	c := &http.Client{Timeout: 20 * time.Second, Transport: tr, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Scheme != "https" || r.URL.Host != req.URL.Host || r.URL.User != nil {
			return errors.New("redirect denied")
		}
		return nil
	}}
	res, e := c.Do(req)
	if e != nil {
		var ne net.Error
		if errors.As(e, &ne) && ne.Timeout() {
			return errors.New("timeout")
		}
		var te *tls.CertificateVerificationError
		if errors.As(e, &te) {
			return errors.New("TLS certificate")
		}
		return errors.New("network or redirect denied")
	}
	defer res.Body.Close()
	for _, k := range []string{"x-hwid-max-devices-reached", "x-hwid-not-supported"} {
		if strings.EqualFold(strings.TrimSpace(res.Header.Get(k)), "true") {
			return errors.New(k)
		}
	}
	if res.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if e != nil || len(b) > 2<<20 {
		return errors.New("download failed or too large")
	}
	if _, e = parse(string(b)); e != nil {
		return e
	}
	p.Raw = string(b)
	p.Meta = map[string]string{}
	for _, k := range strings.Fields("profile-title flclashx-servicename flclashx-servicelogo flclashx-serverinfo announce") {
		if v := res.Header.Get(k); v != "" {
			p.Meta[k] = decode(v)
		}
	}
	for _, k := range strings.Fields("support-url profile-web-page-url flclashx-widgets flclashx-view flclashx-special flclashx-settings flclashx-buyplan flclashx-buytraffic flclashx-background profile-update-interval") {
		if v := res.Header.Get(k); v != "" {
			p.Meta[k] = v
		}
	}
	for _, part := range strings.Split(res.Header.Get("subscription-userinfo"), ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		k = strings.ToLower(strings.TrimSpace(k))
		switch k {
		case "upload", "download", "total", "expire":
			if n, e := strconv.ParseFloat(strings.TrimSpace(v), 64); e == nil && n >= 0 && n < 1<<63 {
				p.Meta[k] = strconv.FormatInt(int64(n), 10)
			}
		}
	}
	return nil
}
func record(p *Profile, e error) {
	now := time.Now()
	status := "OK"
	if e != nil {
		status = e.Error()
	} else {
		p.Last = now.Unix()
	}
	p.History = append([]string{now.Format(time.RFC3339) + " " + status}, p.History...)
	if len(p.History) > 20 {
		p.History = p.History[:20]
	}
	nextUpdate(p, now)
}
func nextUpdate(p *Profile, now time.Time) {
	h := p.Hours
	if h == 0 {
		h, _ = strconv.Atoi(p.Meta["profile-update-interval"])
		if h <= 0 || h > 8784 {
			h = 24
		}
	}
	p.Next = 0
	if h > 0 && p.URL != "" {
		p.Next = now.Add(time.Duration(h) * time.Hour).Unix()
	}
}
func update(p Profile, download bool) error {
	if p.Name == "" || len(p.Name) > 128 || p.Hours < -1 || p.Hours > 8784 {
		return errors.New("invalid profile")
	}
	s := copyState()
	old, exists := s.Profiles[p.Name]
	p.Last, p.Next, p.History, p.Meta = old.Last, old.Next, old.History, old.Meta
	var e error
	if download {
		e = fetch(&p, s.HWID, transport)
		if e == nil {
			record(&p, nil)
		}
	}
	if e == nil {
		if !download && (p.URL != old.URL || p.Hours != old.Hours) {
			nextUpdate(&p, time.Now())
		}
		s.Profiles[p.Name] = p
		if s.Active == "" {
			s.Active = p.Name
		}
		if s.Active != p.Name && shared(s.Profiles[s.Active]) && shared(old) && !shared(p) {
			if _, e = candidateCheck(s, p); e != nil {
				return e
			}
		}
		if s.Active == p.Name || ((shared(p) || shared(old)) && shared(s.Profiles[s.Active])) {
			e = apply(s, wanted || state.Active == "" && env("MIHOMO_AUTO_START", "true") == "true")
		} else if _, e = candidateCheck(s, p); e == nil {
			e = save(s)
		}
	}
	if e != nil && exists && download {
		record(&old, e)
		s = copyState()
		s.Profiles[p.Name] = old
		if err := save(s); err != nil {
			return err
		}
	}
	return e
}
func schedule() {
	for range time.Tick(time.Minute) {
		mu.Lock()
		for _, p := range state.Profiles {
			if p.Next > 0 && p.Next <= time.Now().Unix() {
				update(p, true)
			}
		}
		mu.Unlock()
	}
}

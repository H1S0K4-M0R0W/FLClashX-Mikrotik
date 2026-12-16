package main

import (
	"errors"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var subName = regexp.MustCompile("^SUB[1-9][0-9]*$")

func importNames() []string {
	var names []string
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		if subName.MatchString(key) && value != "" {
			names = append(names, key)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) < len(names[j])
		}
		return names[i] < names[j]
	})
	return names
}
func canImport() bool { return len(state.Profiles) == 0 && len(importNames()) > 0 }
func legacyProfile(name string) (Profile, error) {
	p := Profile{Name: name, Strategy: "pool", URL: os.Getenv(name), Headers: map[string]string{}}
	seconds, e := strconv.Atoi(env("PROVIDER_INTERVAL", "21600"))
	if e != nil || seconds < 3600 || seconds%3600 != 0 || seconds > 8784*3600 {
		return p, errors.New("PROVIDER_INTERVAL must be whole hours in seconds")
	}
	p.Hours = seconds / 3600
	for _, pair := range strings.FieldsFunc(os.Getenv("PROVIDER_HEADER_"+name), func(r rune) bool { return r == '|' || r == '#' }) {
		i := strings.IndexAny(pair, ":=")
		if i < 1 {
			return p, errors.New("invalid provider header")
		}
		key := http.CanonicalHeaderKey(strings.TrimSpace(pair[:i]))
		value := strings.Trim(strings.TrimSpace(pair[i+1:]), "\"")
		if key == "" || value == "" || strings.ContainsAny(value, "\r\n") {
			return p, errors.New("invalid provider header")
		}
		switch key {
		case "User-Agent":
			p.UA = value
		case "X-Hwid", "X-Device-Os", "X-Ver-Os", "X-Device-Model":
			return p, errors.New("device identity must be managed locally")
		default:
			p.Headers[key] = value
		}
	}
	return p, nil
}

// Called only by an authenticated administrator. Commit all profiles together.
func importLegacy(tr http.RoundTripper) error {
	if !canImport() {
		return errors.New("import requires empty profiles and SUBn")
	}
	s := copyState()
	names := importNames()
	for _, name := range names {
		p, e := legacyProfile(name)
		if e != nil {
			return e
		}
		if e = fetch(&p, s.HWID, tr); e != nil {
			return errors.New(name + ": " + e.Error())
		}
		record(&p, nil)
		s.Profiles[name] = p
	}
	s.Active = names[0]
	return apply(s, env("MIHOMO_AUTO_START", "true") == "true")
}

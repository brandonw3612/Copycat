package proxy

import (
	"net"
	"strings"
)

// DefaultMitmDomains are the NetEase Cloud Music domains intercepted by default.
var DefaultMitmDomains = []string{
	"music.163.com",
	"*.music.163.com",
}

// DomainMatcher decides whether an HTTPS CONNECT host should be MITM'd or tunneled verbatim.
type DomainMatcher struct {
	mitmAll  bool
	exact    map[string]struct{}
	suffixes []string // stored with leading dot, e.g. ".music.163.com"
}

// NewDomainMatcher builds a matcher from domain patterns such as "music.163.com" or "*.music.163.com".
// When mitmAll is true, every host matches.
func NewDomainMatcher(patterns []string, mitmAll bool) *DomainMatcher {
	m := &DomainMatcher{
		mitmAll: mitmAll,
		exact:   make(map[string]struct{}),
	}
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if p == "*" {
			m.mitmAll = true
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix := strings.TrimPrefix(p, "*") // keeps leading "."
			if len(suffix) > 1 {
				m.suffixes = append(m.suffixes, suffix)
			}
			continue
		}
		m.exact[p] = struct{}{}
	}
	return m
}

// ParseDomainList splits a comma-separated list of domain patterns.
func ParseDomainList(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

// Matches reports whether host (which may include ":port") should be MITM'd.
func (m *DomainMatcher) Matches(host string) bool {
	if m == nil {
		return false
	}
	if m.mitmAll {
		return true
	}

	h := strings.TrimSpace(host)
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" {
		return false
	}

	if _, ok := m.exact[h]; ok {
		return true
	}
	for _, suffix := range m.suffixes {
		if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
			return true
		}
	}
	return false
}

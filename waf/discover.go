package waf

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	maxPageBytes   = 16 << 20
	maxScriptBytes = 8 << 20
	maxScriptScan  = 10
)

var (
	// Same-origin challenge mounts look like /__challenge_<id>/<hash>/<hash>.
	reSameOrigin = regexp.MustCompile(`(/__challenge_[A-Za-z0-9_-]+/[A-Fa-f0-9]{8,}/[A-Fa-f0-9]{8,})`)
	// Token hosts carry the challenge.js and the inputs/verify endpoints.
	reTokenHost = regexp.MustCompile(`https://[A-Za-z0-9.-]+\.token\.awswaf\.com/[^\s"'<>\\]+`)
	// SDK hosts appear on some older and some embedded distributions.
	reSDKHost = regexp.MustCompile(`https://[A-Za-z0-9.-]+\.sdk\.awswaf\.com/[A-Za-z0-9]+/[A-Za-z0-9]+/challenge\.js`)
	reScript  = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)
)

// discover loads the protected page, reads the challenge URL and the
// distribution context. When opts.ChallengeURL is set the page is still
// fetched for gokuProps, but a failure there is not fatal.
func (s *Solver) discover(ctx context.Context) (*Challenge, error) {
	ch := &Challenge{}

	if s.opts.ChallengeURL != "" {
		raw := trimChallengeRef(strings.TrimSpace(s.opts.ChallengeURL))
		if raw == "" {
			return nil, fmt.Errorf("waf: empty challenge url override")
		}
		u, err := s.pageURL.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("waf: challenge url override: %w", err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("waf: challenge url override must be http(s), got %q", u.Scheme)
		}
		u.Fragment = ""
		ch.URL = u.String()
	}

	page, pageErr := s.fetch(ctx, "GET", s.pageURLStr, pageRequestHeaders(s.profile), nil, maxPageBytes)
	if pageErr == nil {
		if g := parseGoku(page.Body); g != nil {
			ch.Goku = g
		}
		ch.CookieDomains = parseCookieDomains(page.Body)
		if ch.URL == "" {
			if ref, ok := findChallengeRef(page.Body); ok {
				ch.URL = s.resolveRef(ref)
			}
		}
	} else {
		s.logf("page load failed: %v", pageErr)
	}

	// SPAs and pages that build the challenge from a bundle do not put the
	// token host in the document. Pull the same-origin scripts and look there.
	if ch.URL == "" && pageErr == nil {
		if ref := s.scanScripts(ctx, page.Body); ref != "" {
			ch.URL = s.resolveRef(ref)
		}
	}

	if ch.URL == "" {
		if pageErr != nil {
			return nil, fmt.Errorf("%w: page load failed: %v", ErrNoChallenge, pageErr)
		}
		return nil, ErrNoChallenge
	}

	ch.SameOrigin = sameOrigin(ch.URL, s.pageURLStr)
	if ch.SameOrigin {
		// A same-origin challenge inherits the page host for cookies.
		if len(ch.CookieDomains) == 0 {
			ch.CookieDomains = []string{s.pageURL.Hostname()}
		}
	}
	return ch, nil
}

func (s *Solver) resolveRef(ref string) string {
	ref = trimChallengeRef(strings.TrimSpace(ref))
	if ref == "" {
		return ""
	}
	u, err := s.pageURL.Parse(ref)
	if err != nil {
		return ""
	}
	return u.String()
}

// scanScripts walks at most maxScriptScan document scripts and returns the
// first challenge reference it finds.
func (s *Solver) scanScripts(ctx context.Context, body []byte) string {
	matches := reScript.FindAllSubmatch(body, maxScriptScan*2)
	seen := make(map[string]bool)
	scanned := 0

	for _, m := range matches {
		if scanned >= maxScriptScan {
			break
		}
		ref := strings.TrimSpace(string(m[1]))
		if ref == "" {
			continue
		}
		u, err := s.pageURL.Parse(ref)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		key := u.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		scanned++

		res, err := s.fetch(ctx, "GET", key, scriptRequestHeaders(s.profile, s.pageURLStr), nil, maxScriptBytes)
		if err != nil {
			s.logf("script scan skipped %s: %v", key, err)
			continue
		}
		if found, ok := findChallengeRef(res.Body); ok {
			s.logf("challenge found in script %s", key)
			return found
		}
	}
	return ""
}

// findChallengeRef returns the raw reference. Absolute token/sdk hosts are
// preferred over a same-origin mount because they are unambiguous.
func findChallengeRef(body []byte) (string, bool) {
	if m := reTokenHost.Find(body); m != nil {
		if ref := trimChallengeRef(string(m)); ref != "" {
			return ref, true
		}
	}
	if m := reSDKHost.Find(body); m != nil {
		if ref := trimChallengeRef(string(m)); ref != "" {
			return ref, true
		}
	}
	if m := reSameOrigin.FindSubmatch(body); m != nil {
		return string(m[1]), true
	}
	return "", false
}

// trimChallengeRef normalises a URL or path down to the challenge base: no
// /challenge.js suffix, no query string, no trailing slash.
func trimChallengeRef(ref string) string {
	ref = strings.TrimSpace(ref)
	ref = strings.TrimRight(ref, ".,);'\"\\")
	if i := strings.Index(ref, "/challenge.js"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.IndexByte(ref, '?'); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.IndexByte(ref, '#'); i >= 0 {
		ref = ref[:i]
	}
	return strings.TrimRight(ref, "/")
}

// sameOrigin compares scheme, host and effective port, which is what the
// browser does when it decides sec-fetch-site. A default port written
// explicitly is the same origin as one that is omitted.
func sameOrigin(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Hostname(), ub.Hostname()) &&
		effectivePort(ua) == effectivePort(ub)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

// parseGoku reads window.gokuProps from the page. The first assignment is
// used, which is the one in every distribution seen so far; earlier mentions in
// comments or strings are skipped. The raw object is preserved byte for byte
// and echoed back later.
func parseGoku(body []byte) *GokuProps {
	rest, ok := findAssignment(body, []byte("gokuProps"))
	if !ok {
		return nil
	}
	brace := bytes.IndexByte(rest, '{')
	if brace < 0 {
		return nil
	}
	obj, ok := scanBalanced(rest[brace:], '{', '}')
	if !ok {
		return nil
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(obj), &fields); err != nil {
		return nil
	}

	read := func(name string) string {
		raw, ok := fields[name]
		if !ok {
			return ""
		}
		var v string
		if json.Unmarshal(raw, &v) != nil {
			return ""
		}
		return v
	}

	return &GokuProps{
		Raw:     json.RawMessage(obj),
		Key:     read("key"),
		IV:      read("iv"),
		Context: read("context"),
	}
}

// findAssignment returns the bytes after the first `identifier =` occurrence.
// Whitespace between the identifier and the equals sign is allowed; a mention
// without an assignment (a comment, a string, a property read) is skipped.
func findAssignment(body, ident []byte) ([]byte, bool) {
	off := 0
	for off < len(body) {
		idx := bytes.Index(body[off:], ident)
		if idx < 0 {
			return nil, false
		}
		idx += off
		if idx > 0 && isIdentByte(body[idx-1]) {
			off = idx + len(ident)
			continue
		}
		rest := bytes.TrimLeft(body[idx+len(ident):], " \t\r\n")
		if len(rest) > 0 && rest[0] == '=' {
			// `==` and `=>` are comparisons and arrows, not assignments.
			if len(rest) > 1 && (rest[1] == '=' || rest[1] == '>') {
				off = idx + len(ident)
				continue
			}
			return rest[1:], true
		}
		off = idx + len(ident)
	}
	return nil, false
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
}

// parseCookieDomains reads window.awsWafCookieDomainList. The first entry is
// the domain the token is valid for, which is not always the page host.
func parseCookieDomains(body []byte) []string {
	rest, ok := findAssignment(body, []byte("awsWafCookieDomainList"))
	if !ok {
		return nil
	}
	bracket := bytes.IndexByte(rest, '[')
	if bracket < 0 {
		return nil
	}
	arr, ok := scanBalanced(rest[bracket:], '[', ']')
	if !ok {
		return nil
	}
	var domains []string
	if err := json.Unmarshal([]byte(arr), &domains); err != nil {
		return nil
	}
	out := domains[:0]
	for _, d := range domains {
		d = strings.TrimSpace(strings.TrimPrefix(d, "."))
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

// scanBalanced returns the balanced open..close span starting at s[0]. It is
// string-aware, because gokuProps.context is a long base64 value that may
// contain braces.
func scanBalanced(s []byte, open, close byte) (string, bool) {
	depth := 0
	inString := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return string(s[:i+1]), true
			}
		}
	}
	return "", false
}

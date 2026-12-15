package waf

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Author is stamped on every binary, header and response this project emits.
const Author = "@BossSHooTeR"

// AuthorURL is the author's contact. It is the same string the README and the
// binary banners print, so support goes one place.
const AuthorURL = "https://t.me/BossSHooTeR"

// ChannelURL is the official channel this project is published through.
const ChannelURL = "https://t.me/MarocainsCracking"

// Version is the library version. The binaries override it at link time.
const Version = "1.0.0"

// DefaultKeyHex is the AES-256 key AWS WAF ships in challenge.js when a
// distribution does not put its own key in gokuProps. It has been stable for a
// long time, but it is checked against the page on every solve: when the
// distribution rotates it, gokuProps.key wins.
const DefaultKeyHex = "6f71a512b1e035eaab53d8be73120d3fb68a0ca346b9560aab3e5cdf753d5e98"

var (
	// ErrNoChallenge means the page loaded but no challenge URL could be
	// found in the document or in any of its scripts.
	ErrNoChallenge = errors.New("waf: challenge url not found")

	// ErrUnsupportedPoW means the inputs endpoint asked for an algorithm this
	// solver does not implement. It is reported instead of guessing.
	ErrUnsupportedPoW = errors.New("waf: unsupported proof of work")

	// ErrNoToken means every verify round finished without a token, neither
	// in the response body nor in the cookie jar.
	ErrNoToken = errors.New("waf: no token returned")
)

// StatusError is an unexpected HTTP status from the page, the inputs endpoint
// or the verify endpoint. Body keeps the first bytes for the caller's log.
type StatusError struct {
	Op     string
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("waf: %s returned status %d", e.Op, e.Status)
	}
	return fmt.Sprintf("waf: %s returned status %d: %s", e.Op, e.Status, e.Body)
}

// Screen is the rectangle reported in screenInfo and the capabilities block.
type Screen struct {
	Width       int `json:"width"`
	Height      int `json:"height"`
	AvailHeight int `json:"availHeight"`
	Depth       int `json:"depth"`
}

// Profile is a browser identity. The user agent, client hints, screen and GPU
// pool entry have to agree with each other; mixing them is the fastest way to
// get scored as a bot.
type Profile struct {
	Tag            string `json:"tag"`
	Name           string `json:"name"`
	UserAgent      string `json:"userAgent"`
	AcceptLanguage string `json:"acceptLanguage"`
	Platform       string `json:"platform"`
	Mobile         bool   `json:"mobile"`
	Brands         string `json:"secChUa"`
	Screen         Screen `json:"screen"`
	gpu            int
}

// ScreenInfo renders the dash-separated screen string challenge.js expects.
func (p Profile) ScreenInfo() string {
	return fmt.Sprintf("%d-%d-%d-%d-*-*-*", p.Screen.Width, p.Screen.Height, p.Screen.AvailHeight, p.Screen.Depth)
}

// GokuProps is the per-distribution context embedded in the challenge page.
// Raw is what goes back on the wire, untouched, so fields added by AWS later
// survive the trip.
type GokuProps struct {
	Raw     json.RawMessage
	Key     string
	IV      string
	Context string
}

// Challenge is the result of reading a protected page.
type Challenge struct {
	URL           string
	SameOrigin    bool
	Goku          *GokuProps
	CookieDomains []string
}

// Options controls one solve. The zero value is usable: it picks the default
// profile, a 25 second timeout and two verify rounds.
type Options struct {
	// Profile is a tag from Profiles(): windows-chrome, mac-chrome,
	// linux-chrome or android-chrome. Empty means windows-chrome.
	Profile string
	// Proxy accepts http://user:pass@host:port, host:port,
	// host:port:user:pass or socks5://user:pass@host:port.
	Proxy string
	// Timeout bounds each HTTP leg. Default 25s.
	Timeout time.Duration
	// Rounds is how many verify passes to run. Default 2.
	Rounds int
	// Workers is the number of PoW goroutines. Default is bounded by CPU
	// count, and capped at four for scrypt because every worker allocates.
	Workers int
	// MaxRetries is the number of extra verify attempts after a retryable
	// status (400, 408, 425, 429, 5xx). Default 3, -1 disables.
	MaxRetries int
	// ChallengeURL skips discovery and points straight at the token host.
	ChallengeURL string
	// Domain overrides the cookie domain sent in the payload.
	Domain string
	// IVPolicy controls the GCM nonce. auto and random use a fresh random
	// 12-byte nonce per seal, which is what challenge.js does. goku reuses
	// gokuProps.iv when the page provides one, as a research escape hatch:
	// it makes every envelope from a distribution share one nonce.
	IVPolicy string
	// Seed makes the telemetry reproducible. Zero seeds from crypto/rand.
	Seed int64
	// Logf receives progress lines. Nil discards them.
	Logf func(format string, args ...any)
	// HTTPClient replaces the built-in client. Useful in tests.
	HTTPClient *http.Client
}

// Result is one solved session.
type Result struct {
	Token        string `json:"token"`
	Domain       string `json:"domain"`
	Profile      string `json:"profile"`
	ChallengeURL string `json:"challengeUrl"`
	Rounds       int    `json:"rounds"`
	Attempts     int    `json:"attempts"`
	ElapsedMS    int64  `json:"elapsedMs"`
}

// metric is one entry of the metrics array challenge.js sends.
type metric struct {
	Name  string `json:"name"`
	Value any    `json:"value"`
	Unit  string `json:"unit"`
}

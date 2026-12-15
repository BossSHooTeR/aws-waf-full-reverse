package waf

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxInputsBytes = 4 << 20
	maxVerifyBytes = 4 << 20
)

// Solver runs one page through the challenge flow. It is not safe for
// concurrent use: the page URL, RNG and cookie state are per-solver. Build one
// solver per request, or pool them at a higher level (see Pool).
type Solver struct {
	opts       Options
	profile    Profile
	client     *http.Client
	pageURL    *url.URL
	pageURLStr string
	rng        *rand.Rand
	logf       func(format string, args ...any)
}

// NewSolver validates options and builds the HTTP client. Passing an
// http.Client in Options skips the built-in transport, which is what the tests
// do.
func NewSolver(opts Options) (*Solver, error) {
	profile, err := ProfileByTag(opts.Profile)
	if err != nil {
		return nil, err
	}
	opts.Profile = profile.Tag

	if opts.Timeout <= 0 {
		opts.Timeout = 25 * time.Second
	}
	if opts.Rounds <= 0 {
		opts.Rounds = 2
	}
	if opts.Rounds > 4 {
		opts.Rounds = 4
	}

	if opts.MaxRetries == 0 {
		opts.MaxRetries = 3
	} else if opts.MaxRetries < 0 {
		opts.MaxRetries = 0
	}
	if opts.MaxRetries > 6 {
		opts.MaxRetries = 6
	}

	switch opts.IVPolicy {
	case "":
		opts.IVPolicy = "auto"
	case "auto", "random", "goku":
	default:
		return nil, fmt.Errorf("waf: iv policy must be auto, random or goku, got %q", opts.IVPolicy)
	}

	client := opts.HTTPClient
	if client == nil {
		client, err = buildHTTPClient(opts)
		if err != nil {
			return nil, err
		}
	}

	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	return &Solver{
		opts:    opts,
		profile: profile,
		client:  client,
		rng:     newRand(opts.Seed),
		logf:    logf,
	}, nil
}

// Solve runs the page and returns a token. The page URL has to be absolute.
// Every request uses the same client, cookie jar and exit, which is what the
// verifier expects to see.
func (s *Solver) Solve(ctx context.Context, pageURL string) (*Result, error) {
	start := time.Now()

	u, err := url.Parse(pageURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("waf: page url must be absolute http(s): %q", pageURL)
	}
	u.Fragment = ""
	s.pageURL = u
	s.pageURLStr = u.String()

	ch, err := s.discover(ctx)
	if err != nil {
		return nil, err
	}
	s.logf("challenge %s (same-origin=%v, goku=%v)", ch.URL, ch.SameOrigin, ch.Goku != nil)

	suite, warnings := newSuite(ch.Goku, s.opts.IVPolicy)
	for _, w := range warnings {
		s.logf("warning: %s", w)
	}

	domain := strings.TrimSpace(s.opts.Domain)
	if domain == "" && len(ch.CookieDomains) > 0 {
		domain = ch.CookieDomains[0]
	}
	if domain == "" {
		domain = s.pageURL.Hostname()
	}
	domain = strings.TrimPrefix(domain, ".")

	headers := apiRequestHeaders(s.profile, s.pageURLStr, ch.SameOrigin)
	location := normalizeLocation(s.pageURL)

	var (
		token    string
		attempts int
		rounds   int
	)
	for round := 0; round < s.opts.Rounds; round++ {
		newToken, n, err := s.runRound(ctx, suite, ch, headers, location, domain, token)
		attempts += n
		if err != nil {
			return nil, err
		}
		token = newToken
		rounds++
	}

	if token == "" {
		return nil, ErrNoToken
	}
	s.logf("token acquired in %d round(s), %d verify attempt(s)", rounds, attempts)

	return &Result{
		Token:        token,
		Domain:       domain,
		Profile:      s.profile.Tag,
		ChallengeURL: ch.URL,
		Rounds:       rounds,
		Attempts:     attempts,
		ElapsedMS:    time.Since(start).Milliseconds(),
	}, nil
}

// runRound fetches the inputs once, then seals and posts a fresh signal until
// the verifier accepts it. Rebuilding on every attempt is deliberate: the
// checksum covers the exact JSON, so a retry with the old blob would be
// rejected for the same reason the first one was.
func (s *Solver) runRound(ctx context.Context, suite *Suite, ch *Challenge, headers map[string]string, location, domain, token string) (string, int, error) {
	in, input, spec, err := s.fetchInputs(ctx, ch.URL, headers)
	if err != nil {
		return "", 0, err
	}

	difficulty := in.Difficulty
	if difficulty <= 0 {
		// A missing difficulty is treated as the reference does: one bit.
		// Solving a little harder than asked is harmless; solving less is a
		// guaranteed reject.
		difficulty = 1
	}
	memory := in.Memory
	if memory <= 0 {
		memory = 128
	}
	hasToken := token != ""
	if in.ChallengeType == "" {
		s.logf("inputs omit challenge_type, assuming SHA256")
	}

	attempts := 0
	var last error
	for attempt := 0; attempt <= s.opts.MaxRetries; attempt++ {
		if attempt > 0 {
			wait := time.Duration(1500*(1<<uint(attempt-1))) * time.Millisecond
			s.logf("verify retry %d/%d in %s: %v", attempt, s.opts.MaxRetries, wait, last)
			if err := sleepCtx(ctx, wait); err != nil {
				return "", attempts, err
			}
		}
		attempts++

		ms, fp := buildMetrics(s.rng, hasToken)
		ms = addTimingMetrics(ms, s.rng)
		sig := buildSignal(s.profile, s.rng, location, fp, time.Now())

		encoded, sum, err := suite.Encode(sig)
		if err != nil {
			return "", attempts, err
		}
		sealed, err := suite.Seal(encoded)
		if err != nil {
			return "", attempts, err
		}
		solution, err := s.solvePoW(ctx, spec, input, sum, difficulty, memory)
		if err != nil {
			return "", attempts, err
		}

		var existing *string
		if token != "" {
			t := token
			existing = &t
		}
		body, ctype, err := buildVerifyBody(spec, in.Challenge, solution, sum, sealed, domain, existing, ms, ch.Goku)
		if err != nil {
			return "", attempts, err
		}
		verifyURL, err := verifyEndpoint(ch.URL, spec.endpoint)
		if err != nil {
			return "", attempts, err
		}

		postHeaders := cloneHeaders(headers)
		postHeaders["content-type"] = ctype
		res, err := s.fetch(ctx, "POST", verifyURL, postHeaders, body, maxVerifyBytes)
		if err != nil {
			last = err
			continue
		}

		switch {
		case res.Status == 200 || res.Status == 201 || res.Status == 202:
			newToken := parseToken(res.Body)
			if newToken == "" {
				newToken = tokenFromSetCookie(res.Header)
			}
			if newToken == "" {
				newToken = s.cookieToken()
			}
			if newToken != "" {
				return newToken, attempts, nil
			}
			last = fmt.Errorf("%w (status %d, body %q)", ErrNoToken, res.Status, bodySnippet(res.Body))
		case retryableStatus(res.Status):
			last = &StatusError{Op: "verify", Status: res.Status, Body: bodySnippet(res.Body)}
		default:
			return "", attempts, &StatusError{Op: "verify", Status: res.Status, Body: bodySnippet(res.Body)}
		}
	}

	if last == nil {
		last = ErrNoToken
	}
	return "", attempts, last
}

func (s *Solver) fetchInputs(ctx context.Context, chal string, headers map[string]string) (*inputsResponse, string, challengeSpec, error) {
	ep, err := inputsEndpoint(chal)
	if err != nil {
		return nil, "", challengeSpec{}, err
	}
	res, err := s.fetch(ctx, "GET", ep, headers, nil, maxInputsBytes)
	if err != nil {
		return nil, "", challengeSpec{}, err
	}
	if res.Status != 200 {
		return nil, "", challengeSpec{}, &StatusError{Op: "inputs", Status: res.Status, Body: bodySnippet(res.Body)}
	}
	in, input, spec, err := parseInputs(res.Body)
	if err != nil {
		return nil, "", challengeSpec{}, err
	}
	return in, input, spec, nil
}

func (s *Solver) solvePoW(ctx context.Context, spec challengeSpec, input, sum string, difficulty, memory int) (string, error) {
	switch spec.kind {
	case powBandwidth:
		return bandwidthSolution(difficulty), nil
	case powSHA256:
		return solveSHA256(ctx, input, sum, difficulty, powWorkers(spec.kind, s.opts.Workers), maxIterations)
	case powScrypt:
		return solveScrypt(ctx, input, sum, difficulty, memory, powWorkers(spec.kind, s.opts.Workers), maxIterations)
	default:
		return "", ErrUnsupportedPoW
	}
}

func (s *Solver) cookieToken() string {
	if s.client.Jar == nil || s.pageURL == nil {
		return ""
	}
	for _, c := range s.client.Jar.Cookies(s.pageURL) {
		if c.Name == "aws-waf-token" && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func parseToken(body []byte) string {
	var obj struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &obj); err == nil && strings.TrimSpace(obj.Token) != "" {
		return strings.TrimSpace(obj.Token)
	}
	var s string
	if err := json.Unmarshal(body, &s); err == nil {
		return strings.TrimSpace(s)
	}
	return ""
}

// tokenFromSetCookie is the fallback for the distributions that answer with a
// 2xx and an empty body, setting aws-waf-token only in the header. The jar
// covers the normal case; this covers a cookie scoped to a host the jar will
// not return for the page.
func tokenFromSetCookie(h http.Header) string {
	for _, line := range h.Values("Set-Cookie") {
		pair, _, _ := strings.Cut(line, ";")
		name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(name), "aws-waf-token") {
			if v := strings.TrimSpace(value); v != "" {
				return v
			}
		}
	}
	return ""
}

func retryableStatus(status int) bool {
	switch status {
	case 400, 408, 425, 429, 500, 502, 503, 504:
		return true
	default:
		return false
	}
}

func cloneHeaders(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

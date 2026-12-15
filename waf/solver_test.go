package waf

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/scrypt"
)

const (
	testIV        = "00112233445566778899aabb"
	testChallenge = "/__challenge_test/0123456789abcdef/0123456789abcdef"
	testInput     = "test-input-token"
)

// testWAF is a minimal stand-in for a protected site. It serves the page, the
// inputs and the verify endpoint, and it actually validates what the solver
// sends: decryption, checksum, telemetry shape and the PoW answer.
type testWAF struct {
	t          *testing.T
	mode       string
	difficulty int
	server     *httptest.Server
	suite      *Suite

	mu       sync.Mutex
	existing []string
}

func newTestWAF(t *testing.T, mode string) *testWAF {
	t.Helper()
	w := &testWAF{t: t, mode: mode}
	switch mode {
	case "sha256", "cookie":
		w.difficulty = 6
	case "scrypt":
		w.difficulty = 4
	case "bandwidth":
		w.difficulty = 1
	default:
		t.Fatalf("unknown mode %q", mode)
	}
	w.suite, _ = newSuite(&GokuProps{Key: DefaultKeyHex, IV: testIV}, "auto")
	w.server = httptest.NewServer(http.HandlerFunc(w.handle))
	t.Cleanup(w.server.Close)
	return w
}

func (w *testWAF) handle(rw http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/login":
		rw.Header().Set("content-type", "text/html; charset=utf-8")
		fmt.Fprintf(rw, `<!doctype html><html><head>
<script>window.gokuProps = {"key":"%s","iv":"%s","context":"test-context","rnd":"abc"};</script>
<script>window.awsWafCookieDomainList = [".example.com"];</script>
</head><body><script src="%s/challenge.js"></script></body></html>`, DefaultKeyHex, testIV, testChallenge)

	case r.URL.Path == testChallenge+"/inputs":
		if got := r.URL.Query().Get("client"); got != "browser" {
			w.fail(rw, "inputs client query = %q", got)
			return
		}
		if got := r.Header.Get("Origin"); got != w.server.URL {
			w.fail(rw, "origin header = %q", got)
			return
		}
		rw.Header().Set("content-type", "application/json")
		switch w.mode {
		case "sha256", "cookie":
			fmt.Fprintf(rw, `{"challenge":{"input":%q},"challenge_type":"SHA256","difficulty":%d,"memory":128}`, testInput, w.difficulty)
		case "scrypt":
			fmt.Fprintf(rw, `{"challenge":{"input":%q},"challenge_type":"HashcashScrypt","difficulty":%d,"memory":2}`, testInput, w.difficulty)
		case "bandwidth":
			fmt.Fprintf(rw, `{"challenge":{"input":%q},"challenge_type":"NetworkBandwidth","difficulty":%d}`, testInput, w.difficulty)
		}

	case r.URL.Path == testChallenge+"/verify" && w.mode != "bandwidth":
		w.verifyJSON(rw, r)

	case r.URL.Path == testChallenge+"/mp_verify" && w.mode == "bandwidth":
		w.verifyMultipart(rw, r)

	default:
		http.NotFound(rw, r)
	}
}

type verifyRequest struct {
	Challenge struct {
		Input string `json:"input"`
	} `json:"challenge"`
	Solution      string          `json:"solution"`
	Signals       []signalEntry   `json:"signals"`
	Checksum      string          `json:"checksum"`
	ExistingToken *string         `json:"existing_token"`
	Client        string          `json:"client"`
	Domain        string          `json:"domain"`
	Metrics       []metric        `json:"metrics"`
	GokuProps     json.RawMessage `json:"goku_props"`
}

// signalShape is the subset of the telemetry the verifier checks here.
type signalShape struct {
	UserAgent string         `json:"userAgent"`
	Location  string         `json:"location"`
	WebDriver bool           `json:"webDriver"`
	Metrics   map[string]int `json:"metrics"`
	Canvas    struct {
		Hash          int   `json:"hash"`
		HistogramBins []int `json:"histogramBins"`
	} `json:"canvas"`
	Capabilities struct {
		JS struct {
			Touch bool `json:"touch"`
		} `json:"js"`
	} `json:"capabilities"`
}

func (w *testWAF) verifyJSON(rw http.ResponseWriter, r *http.Request) {
	var req verifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.fail(rw, "decode: %v", err)
		return
	}
	if req.Challenge.Input != testInput {
		w.fail(rw, "challenge input = %q", req.Challenge.Input)
		return
	}
	if req.Client != "Browser" {
		w.fail(rw, "client = %q", req.Client)
		return
	}
	if req.Domain != "example.com" {
		w.fail(rw, "domain = %q", req.Domain)
		return
	}
	if len(req.GokuProps) == 0 || !strings.Contains(string(req.GokuProps), "test-context") {
		w.fail(rw, "goku_props missing: %s", req.GokuProps)
		return
	}

	sig := w.openSignal(rw, req.Signals, req.Checksum)
	if sig == nil {
		return
	}
	if sig.UserAgent != mustProfile(w.t).UserAgent {
		w.fail(rw, "user agent = %q", sig.UserAgent)
		return
	}
	if sig.Location != w.server.URL+"/login/" {
		w.fail(rw, "location = %q", sig.Location)
		return
	}
	if sig.WebDriver {
		w.fail(rw, "webDriver true")
		return
	}
	if len(sig.Canvas.HistogramBins) != 256 {
		w.fail(rw, "canvas bins = %d", len(sig.Canvas.HistogramBins))
		return
	}
	if len(sig.Metrics) != len(collectors) {
		w.fail(rw, "signal metrics = %d", len(sig.Metrics))
		return
	}
	if len(req.Metrics) != len(collectors)+8+3 {
		w.fail(rw, "payload metrics = %d", len(req.Metrics))
		return
	}

	sum := sha256.Sum256([]byte(testInput + req.Checksum + req.Solution))
	if leadingZeroBits(sum[:]) < w.difficulty && w.mode == "sha256" {
		w.fail(rw, "solution %q does not meet difficulty %d", req.Solution, w.difficulty)
		return
	}
	if w.mode == "scrypt" {
		key, err := scrypt.Key([]byte(testInput+req.Checksum+req.Solution), []byte(req.Checksum), 2, scryptR, scryptP, scryptKeyLen)
		if err != nil || leadingZeroBits(key) < w.difficulty {
			w.fail(rw, "scrypt solution %q does not meet difficulty %d (err %v)", req.Solution, w.difficulty, err)
			return
		}
	}
	if got := r.Header.Get("Origin"); got != w.server.URL {
		w.fail(rw, "verify origin = %q", got)
		return
	}

	w.issueToken(rw, req.ExistingToken)
}

func (w *testWAF) verifyMultipart(rw http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(2 << 20); err != nil {
		w.fail(rw, "multipart: %v", err)
		return
	}
	solution := r.FormValue("solution_data")
	metadata := r.FormValue("solution_metadata")
	raw, err := base64.StdEncoding.DecodeString(solution)
	if err != nil {
		w.fail(rw, "solution_data base64: %v", err)
		return
	}
	if len(raw) != 1024 {
		w.fail(rw, "solution_data = %d bytes, want 1024", len(raw))
		return
	}

	var meta struct {
		Solution      any             `json:"solution"`
		Signals       []signalEntry   `json:"signals"`
		Checksum      string          `json:"checksum"`
		ExistingToken any             `json:"existing_token"`
		GokuProps     json.RawMessage `json:"goku_props"`
		Metrics       []metric        `json:"metrics"`
	}
	if err := json.Unmarshal([]byte(metadata), &meta); err != nil {
		w.fail(rw, "metadata json: %v", err)
		return
	}
	if meta.Solution != nil {
		w.fail(rw, "metadata solution = %v", meta.Solution)
		return
	}
	if meta.ExistingToken != nil {
		w.fail(rw, "metadata existing_token = %v", meta.ExistingToken)
		return
	}
	sig := w.openSignal(rw, meta.Signals, meta.Checksum)
	if sig == nil {
		return
	}
	if len(sig.Canvas.HistogramBins) != 256 {
		w.fail(rw, "canvas bins = %d", len(sig.Canvas.HistogramBins))
		return
	}

	w.issueToken(rw, nil)
}

// openSignal decrypts the envelope, verifies the checksum and parses the
// telemetry. It writes the error response itself and returns nil on failure.
func (w *testWAF) openSignal(rw http.ResponseWriter, signals []signalEntry, sum string) *signalShape {
	if len(signals) != 1 || signals[0].Name != "Zoey" {
		w.fail(rw, "signals = %+v", signals)
		return nil
	}
	plain, err := w.suite.Open(signals[0].Value.Present)
	if err != nil {
		w.fail(rw, "open signal: %v", err)
		return nil
	}
	hash := strings.IndexByte(plain, '#')
	if hash < 0 {
		w.fail(rw, "signal has no checksum separator")
		return nil
	}
	gotSum, body := plain[:hash], plain[hash+1:]
	if gotSum != sum {
		w.fail(rw, "checksum inside blob = %s, field = %s", gotSum, sum)
		return nil
	}
	if checksum([]byte(body)) != gotSum {
		w.fail(rw, "checksum does not match the JSON body")
		return nil
	}

	var sig signalShape
	if err := json.Unmarshal([]byte(body), &sig); err != nil {
		w.fail(rw, "signal json: %v", err)
		return nil
	}
	return &sig
}

func (w *testWAF) issueToken(rw http.ResponseWriter, existing *string) {
	w.mu.Lock()
	prev := ""
	if existing != nil {
		prev = *existing
	}
	w.existing = append(w.existing, prev)
	n := len(w.existing)
	w.mu.Unlock()

	if w.mode == "cookie" {
		// Empty body, cookie only: the path a jar-scoped or header-scoped
		// distribution takes.
		rw.Header().Add("Set-Cookie", fmt.Sprintf("aws-waf-token=token-%d; Path=/; Secure", n))
		rw.WriteHeader(http.StatusOK)
		return
	}

	rw.Header().Set("content-type", "application/json")
	fmt.Fprintf(rw, `{"token":"token-%d"}`, n)
}

func (w *testWAF) fail(rw http.ResponseWriter, format string, args ...any) {
	w.t.Helper()
	w.t.Errorf("verifier rejected request: "+format, args...)
	rw.WriteHeader(http.StatusBadRequest)
	fmt.Fprintf(rw, `{"error":%q}`, fmt.Sprintf(format, args...))
}

func mustProfile(t *testing.T) Profile {
	t.Helper()
	p, err := ProfileByTag("windows-chrome")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSolveEndToEnd(t *testing.T) {
	cases := []struct {
		mode   string
		rounds int
		token  string
	}{
		{"sha256", 2, "token-2"},
		{"cookie", 2, "token-2"},
		{"scrypt", 2, "token-2"},
		{"bandwidth", 1, "token-1"},
	}

	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			w := newTestWAF(t, c.mode)
			opts := Options{
				Profile:    "windows-chrome",
				Rounds:     c.rounds,
				MaxRetries: -1, // fail fast; retries are covered separately
				HTTPClient: w.server.Client(),
				Timeout:    defaultTestTimeout,
				Seed:       99,
			}
			solver, err := NewSolver(opts)
			if err != nil {
				t.Fatal(err)
			}
			res, err := solver.Solve(context.Background(), w.server.URL+"/login")
			if err != nil {
				t.Fatalf("solve: %v", err)
			}
			if res.Token != c.token {
				t.Fatalf("token = %q, want %q", res.Token, c.token)
			}
			if res.Domain != "example.com" {
				t.Fatalf("domain = %q", res.Domain)
			}
			if res.Profile != "windows-chrome" {
				t.Fatalf("profile = %q", res.Profile)
			}
			if res.Rounds != c.rounds {
				t.Fatalf("rounds = %d", res.Rounds)
			}
			if res.Attempts != c.rounds {
				t.Fatalf("attempts = %d, want %d", res.Attempts, c.rounds)
			}
			if res.ElapsedMS < 0 {
				t.Fatalf("elapsed = %d", res.ElapsedMS)
			}

			w.mu.Lock()
			existing := append([]string(nil), w.existing...)
			w.mu.Unlock()
			if len(existing) != c.rounds {
				t.Fatalf("verified %d times, want %d", len(existing), c.rounds)
			}
			if existing[0] != "" {
				t.Fatalf("first round carried existing_token %q", existing[0])
			}
			if c.rounds > 1 && existing[1] != "token-1" {
				t.Fatalf("second round existing_token = %q, want token-1", existing[1])
			}
		})
	}
}

func TestSolveRetriesOnRetryableStatus(t *testing.T) {
	var (
		mu     sync.Mutex
		bodies []string
	)

	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			fmt.Fprintf(rw, `<html><head><script>window.gokuProps = {"key":"%s"};</script></head><body><script src="%s/challenge.js"></script></body></html>`, DefaultKeyHex, testChallenge)
		case testChallenge + "/inputs":
			fmt.Fprintf(rw, `{"challenge":{"input":%q},"challenge_type":"SHA256","difficulty":4,"memory":128}`, testInput)
		case testChallenge + "/verify":
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			bodies = append(bodies, string(body))
			n := len(bodies)
			mu.Unlock()
			if n == 1 {
				rw.WriteHeader(http.StatusTooManyRequests)
				fmt.Fprint(rw, `{"message":"slow down"}`)
				return
			}
			fmt.Fprint(rw, `{"token":"retry-token"}`)
		default:
			http.NotFound(rw, r)
		}
	}))
	defer ts.Close()

	s, err := NewSolver(Options{
		HTTPClient: ts.Client(),
		Rounds:     1,
		MaxRetries: 1,
		Timeout:    defaultTestTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Solve(context.Background(), ts.URL+"/login")
	if err != nil {
		t.Fatalf("solve: %v", err)
	}
	if res.Token != "retry-token" {
		t.Fatalf("token = %q", res.Token)
	}
	if res.Attempts != 2 {
		t.Fatalf("attempts = %d, want 2", res.Attempts)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("verify posts = %d, want 2", len(bodies))
	}
	// The retry must rebuild the sealed signal: a resend of the same blob is
	// rejected for the same reason the first attempt was.
	if bodies[0] == bodies[1] {
		t.Fatal("retry reused the previous verify body")
	}
	var second verifyRequest
	if err := json.Unmarshal([]byte(bodies[1]), &second); err != nil {
		t.Fatalf("retry body: %v", err)
	}
	if len(second.Signals) != 1 || second.Signals[0].Value.Present == "" {
		t.Fatalf("retry signal = %+v", second.Signals)
	}
}

func TestSolveRejectsRelativeURL(t *testing.T) {
	s, err := NewSolver(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Solve(context.Background(), "/login"); err == nil {
		t.Fatal("relative URL accepted")
	}
}

func TestSolveUnknownProfile(t *testing.T) {
	if _, err := NewSolver(Options{Profile: "netscape-4"}); err == nil {
		t.Fatal("unknown profile accepted")
	}
}

func TestSolveUnsupportedAlgorithm(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			fmt.Fprintf(rw, `<html><head><script>window.gokuProps = {"key":"%s"};</script></head><body><script src="%s/challenge.js"></script></body></html>`, DefaultKeyHex, testChallenge)
		case testChallenge + "/inputs":
			fmt.Fprint(rw, `{"challenge":{"input":"x"},"challenge_type":"QuantumPoW","difficulty":1}`)
		default:
			http.NotFound(rw, r)
		}
	}))
	defer ts.Close()

	s, err := NewSolver(Options{HTTPClient: ts.Client(), MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Solve(context.Background(), ts.URL+"/login")
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("err = %v, want unsupported proof of work", err)
	}
}

func TestParseTokenShapes(t *testing.T) {
	cases := map[string]string{
		`{"token":"abc"}`:   "abc",
		`{"token":" abc "}`: "abc",
		`"raw-token"`:       "raw-token",
		`{}`:                "",
		``:                  "",
		`not json`:          "",
	}
	for body, want := range cases {
		if got := parseToken([]byte(body)); got != want {
			t.Errorf("parseToken(%q) = %q, want %q", body, got, want)
		}
	}
}

func TestTokenFromSetCookie(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "visitor=1; Path=/")
	h.Add("Set-Cookie", "aws-waf-token=cookie-token; Domain=.example.com; Path=/; Secure")
	if got := tokenFromSetCookie(h); got != "cookie-token" {
		t.Fatalf("token = %q", got)
	}
	if got := tokenFromSetCookie(http.Header{}); got != "" {
		t.Fatalf("empty header returned %q", got)
	}
}

func TestRetryableStatus(t *testing.T) {
	for _, s := range []int{400, 408, 425, 429, 500, 502, 503, 504} {
		if !retryableStatus(s) {
			t.Errorf("status %d not retryable", s)
		}
	}
	for _, s := range []int{200, 201, 302, 401, 403, 404} {
		if retryableStatus(s) {
			t.Errorf("status %d retryable", s)
		}
	}
}

const defaultTestTimeout = 20 * time.Second

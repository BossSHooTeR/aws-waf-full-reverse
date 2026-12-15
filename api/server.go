package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/BossSHooTeR/aws-waf-full-reverse/waf"
)

// Config is the server configuration. Every field has a working default when
// left empty.
type Config struct {
	Addr        string
	APIKey      string
	Proxy       string
	Timeout     time.Duration
	Rounds      int
	Workers     int
	PoolTTL     time.Duration
	MaxInflight int
	Version     string
	Logger      *log.Logger

	// Solver is a test hook. Production leaves it nil and the server builds a
	// waf.Solver per request.
	Solver func(ctx context.Context, pageURL string, opts waf.Options) (*waf.Result, error)
}

// Server is the HTTP front end. It owns the token pool and the concurrency
// limiter; the pool owns single-flight.
type Server struct {
	cfg      Config
	pool     *waf.Pool
	sem      chan struct{}
	started  time.Time
	log      *log.Logger
	solve    func(context.Context, string, waf.Options) (*waf.Result, error)
	solves   atomic.Int64
	failures atomic.Int64
	cached   atomic.Int64
}

// New validates the config and returns a ready server.
func New(cfg Config) *Server {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8090"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 25 * time.Second
	}
	if cfg.Rounds <= 0 {
		cfg.Rounds = 2
	}
	if cfg.MaxInflight <= 0 {
		cfg.MaxInflight = 32
	}
	if cfg.Version == "" {
		cfg.Version = waf.Version
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(os.Stdout, "", log.LstdFlags)
	}

	s := &Server{
		cfg:     cfg,
		pool:    waf.NewPool(cfg.PoolTTL, 30*time.Second, 8192),
		sem:     make(chan struct{}, cfg.MaxInflight),
		started: time.Now(),
		log:     cfg.Logger,
		solve:   cfg.Solver,
	}
	if s.solve == nil {
		s.solve = s.defaultSolve
	}
	return s
}

func (s *Server) defaultSolve(ctx context.Context, pageURL string, opts waf.Options) (*waf.Result, error) {
	solver, err := waf.NewSolver(opts)
	if err != nil {
		return nil, err
	}
	return solver.Solve(ctx, pageURL)
}

// Handler returns the routed HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /devices", s.handleDevices)
	mux.HandleFunc("GET /solve", s.withKey(s.handleSolve))
	mux.HandleFunc("POST /solve", s.withKey(s.handleSolve))
	mux.HandleFunc("GET /token", s.withKey(s.handleToken))
	mux.HandleFunc("POST /token", s.withKey(s.handleToken))
	return s.withHeaders(mux)
}

// ListenAndServe blocks until ctx is cancelled or the listener fails.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()

	s.log.Printf("wafapi %s listening on http://%s (%s)", s.cfg.Version, s.cfg.Addr, waf.Author)
	s.log.Printf("channel %s", waf.ChannelURL)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *Server) withHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Server", "wafapi")
		h.Set("X-Powered-By", waf.Author)
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withKey(next http.HandlerFunc) http.HandlerFunc {
	if s.cfg.APIKey == "" {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("x-api-key")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.APIKey)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid x-api-key")
			return
		}
		next(w, r)
	}
}

type solveRequest struct {
	URL          string `json:"url"`
	Proxy        string `json:"proxy"`
	Profile      string `json:"profile"`
	ChallengeURL string `json:"challengeUrl"`
	Domain       string `json:"domain"`
	Rounds       int    `json:"rounds"`
}

type solveResponse struct {
	Success      bool   `json:"success"`
	Author       string `json:"author"`
	Token        string `json:"token,omitempty"`
	Cookie       string `json:"cookie,omitempty"`
	Domain       string `json:"domain,omitempty"`
	Profile      string `json:"profile,omitempty"`
	ChallengeURL string `json:"challengeUrl,omitempty"`
	Rounds       int    `json:"rounds,omitempty"`
	Attempts     int    `json:"attempts,omitempty"`
	ElapsedMS    int64  `json:"elapsedMs"`
	Cached       bool   `json:"cached"`
	Reload       *bool  `json:"reload,omitempty"`
	Error        string `json:"error,omitempty"`
	Code         string `json:"code,omitempty"`
}

func (s *Server) handleSolve(w http.ResponseWriter, r *http.Request) {
	s.execute(w, r, false)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	s.execute(w, r, true)
}

// execute is the common body of /solve and /token. tokenOnly trims the
// response to what a cookie consumer needs.
func (s *Server) execute(w http.ResponseWriter, r *http.Request, tokenOnly bool) {
	req, err := parseSolveRequest(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validateURL(req.URL); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Proxy == "" {
		req.Proxy = s.cfg.Proxy
	}
	if req.Profile == "" {
		req.Profile = "windows-chrome"
	}
	if _, err := waf.ProfileByTag(req.Profile); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Rounds <= 0 || req.Rounds > 4 {
		req.Rounds = s.cfg.Rounds
	}

	queueCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-queueCtx.Done():
		writeError(w, http.StatusServiceUnavailable, "busy", "no solver slot within 30s")
		return
	}

	s.solves.Add(1)

	ctx, cancelSolve := context.WithTimeout(r.Context(), s.cfg.Timeout+5*time.Second)
	defer cancelSolve()

	opts := waf.Options{
		Profile:      req.Profile,
		Proxy:        req.Proxy,
		Timeout:      s.cfg.Timeout,
		Rounds:       req.Rounds,
		Workers:      s.cfg.Workers,
		ChallengeURL: req.ChallengeURL,
		Domain:       req.Domain,
		Logf: func(format string, args ...any) {
			s.log.Printf("solve %s: "+format, append([]any{hostOf(req.URL)}, args...)...)
		},
	}

	key := waf.PoolKey(req.URL, req.Profile, req.Proxy, req.Domain)
	res, cached, err := s.pool.Do(ctx, key, func(ctx context.Context) (*waf.Result, error) {
		return s.solve(ctx, req.URL, opts)
	})
	if cached {
		s.cached.Add(1)
	}
	if err != nil {
		s.failures.Add(1)
		status, code := statusFor(err)
		s.log.Printf("solve %s failed: %v", hostOf(req.URL), err)
		writeError(w, status, code, err.Error())
		return
	}

	resp := solveResponse{
		Success:      true,
		Author:       waf.Author,
		Token:        res.Token,
		Cookie:       "aws-waf-token=" + res.Token,
		Domain:       res.Domain,
		Profile:      res.Profile,
		ChallengeURL: res.ChallengeURL,
		Rounds:       res.Rounds,
		Attempts:     res.Attempts,
		ElapsedMS:    res.ElapsedMS,
		Cached:       cached,
	}
	if tokenOnly {
		reload := true
		resp.Reload = &reload
		resp.Domain = ""
		resp.Profile = ""
		resp.ChallengeURL = ""
		resp.Rounds = 0
		resp.Attempts = 0
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"author":    waf.Author,
		"version":   s.cfg.Version,
		"uptimeSec": int64(time.Since(s.started).Seconds()),
		"poolSize":  s.pool.Len(),
		"solves":    s.solves.Load(),
		"cached":    s.cached.Load(),
		"failures":  s.failures.Load(),
	})
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	type device struct {
		waf.Profile
		ScreenInfo string `json:"screenInfo"`
	}
	profiles := waf.Profiles()
	out := make([]device, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, device{Profile: p, ScreenInfo: p.ScreenInfo()})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"author":   waf.Author,
		"profiles": out,
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, indexHTML)
}

func parseSolveRequest(r *http.Request) (solveRequest, error) {
	var req solveRequest
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		req.URL = firstNonEmpty(q.Get("url"), q.Get("target"))
		req.Proxy = q.Get("proxy")
		req.Profile = q.Get("profile")
		req.ChallengeURL = firstNonEmpty(q.Get("chal"), q.Get("challengeUrl"))
		req.Domain = q.Get("domain")
		if v := q.Get("rounds"); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				req.Rounds = n
			}
		}
		return req, nil
	}

	defer r.Body.Close()
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		return req, fmt.Errorf("body must be a JSON object: %w", err)
	}
	return req, nil
}

func validateURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("url must be http(s), got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("url has no host")
	}
	if u.User != nil {
		return errors.New("url must not carry credentials")
	}
	return nil
}

func statusFor(err error) (int, string) {
	switch {
	case errors.Is(err, waf.ErrNoChallenge):
		return http.StatusUnprocessableEntity, "no_challenge"
	case errors.Is(err, waf.ErrUnsupportedPoW):
		return http.StatusUnprocessableEntity, "unsupported_pow"
	case errors.Is(err, waf.ErrNoToken):
		return http.StatusBadGateway, "no_token"
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "timeout"
	case errors.Is(err, context.Canceled):
		return http.StatusRequestTimeout, "cancelled"
	}
	var se *waf.StatusError
	if errors.As(err, &se) {
		return http.StatusBadGateway, "upstream_status"
	}
	return http.StatusInternalServerError, "solve_failed"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, solveResponse{
		Success: false,
		Author:  waf.Author,
		Error:   msg,
		Code:    code,
	})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

const indexHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>aws-waf-full-reverse</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font: 15px/1.5 system-ui, sans-serif; background: #101215; color: #d7dce2; }
  main { max-width: 720px; margin: 8vh auto; padding: 0 20px; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  p.sub { color: #8b95a1; margin: 0 0 24px; }
  p.sub a { color: #6f9bff; text-decoration: none; }
  p.sub a:hover { text-decoration: underline; }
  label { display: block; font-size: 12px; text-transform: uppercase; letter-spacing: .08em; color: #8b95a1; margin: 14px 0 6px; }
  input, select, button { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #2a2f36; background: #171a1f; color: #e6ebf1; font: inherit; }
  button { margin-top: 18px; background: #2f6df6; border-color: #2f6df6; font-weight: 600; cursor: pointer; }
  button:disabled { opacity: .5; cursor: default; }
  pre { margin-top: 20px; padding: 14px; border-radius: 8px; background: #171a1f; border: 1px solid #2a2f36; white-space: pre-wrap; word-break: break-all; min-height: 22px; }
  .err { color: #ff7b72; }
</style>
</head>
<body>
<main>
  <h1>aws-waf-full-reverse</h1>
  <p class="sub">Browser-free AWS WAF challenge solver. Made by
  <a href="https://t.me/BossSHooTeR" target="_blank" rel="noopener">@BossSHooTeR</a>
  &middot; channel
  <a href="https://t.me/MarocainsCracking" target="_blank" rel="noopener">MarocainsCracking</a>.</p>
  <label for="url">Protected page URL</label>
  <input id="url" placeholder="https://example.com/login" autocomplete="off">
  <label for="profile">Device profile</label>
  <select id="profile">
    <option value="windows-chrome">Windows 10 / Chrome 128</option>
    <option value="mac-chrome">macOS 14 / Chrome 128</option>
    <option value="linux-chrome">Ubuntu 22.04 / Chrome 128</option>
    <option value="android-chrome">Android 14 / Chrome 128</option>
  </select>
  <button id="go">Solve</button>
  <pre id="out">idle</pre>
</main>
<script>
const out = document.getElementById('out');
const btn = document.getElementById('go');

btn.addEventListener('click', async () => {
  const url = document.getElementById('url').value.trim();
  if (!url) { out.textContent = 'url is required'; return; }
  btn.disabled = true;
  out.className = '';
  out.textContent = 'solving...';
  try {
    const res = await fetch('/solve', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url, profile: document.getElementById('profile').value })
    });
    const data = await res.json();
    if (res.ok && data.success && typeof data.token === 'string') {
      out.textContent = 'aws-waf-token=' + data.token;
    } else {
      out.className = 'err';
      out.textContent = (data.code || 'error') + ': ' + (data.error || 'solve failed');
    }
  } catch (err) {
    out.className = 'err';
    out.textContent = 'request failed: ' + err.message;
  } finally {
    btn.disabled = false;
  }
});
</script>
</body>
</html>
`

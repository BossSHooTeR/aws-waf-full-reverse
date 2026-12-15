package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BossSHooTeR/aws-waf-full-reverse/waf"
)

type solveStub func(context.Context, string, waf.Options) (*waf.Result, error)

func newTestServer(t *testing.T, stub solveStub, apiKey string) *httptest.Server {
	t.Helper()
	srv := New(Config{
		Addr:        "127.0.0.1:0",
		APIKey:      apiKey,
		Timeout:     2 * time.Second,
		Rounds:      2,
		PoolTTL:     time.Minute,
		MaxInflight: 4,
		Version:     "test",
		Logger:      log.New(io.Discard, "", 0),
		Solver:      stub,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func call(t *testing.T, ts *httptest.Server, method, path string, body any, headers map[string]string) (*http.Response, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, ts.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("content-type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	var out map[string]any
	raw, _ := io.ReadAll(res.Body)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil && res.Header.Get("content-type") == "application/json; charset=utf-8" {
			t.Fatalf("%s %s returned non-JSON: %s", method, path, raw)
		}
	}
	return res, out
}

func okStub(calls *atomic.Int32) solveStub {
	return func(_ context.Context, pageURL string, opts waf.Options) (*waf.Result, error) {
		calls.Add(1)
		return &waf.Result{
			Token:        "token-abc",
			Domain:       "example.com",
			Profile:      opts.Profile,
			ChallengeURL: "https://token.awswaf.com/x/y/z",
			Rounds:       2,
			Attempts:     2,
			ElapsedMS:    12,
		}, nil
	}
}

func TestSolveAndCache(t *testing.T) {
	var calls atomic.Int32
	ts := newTestServer(t, okStub(&calls), "")

	res, body := call(t, ts, "POST", "/solve", map[string]any{"url": "https://example.com/login"}, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %v", res.StatusCode, body)
	}
	if body["success"] != true || body["token"] != "token-abc" {
		t.Fatalf("body = %v", body)
	}
	if body["author"] != waf.Author {
		t.Fatalf("author = %v", body["author"])
	}
	if body["cookie"] != "aws-waf-token=token-abc" {
		t.Fatalf("cookie = %v", body["cookie"])
	}
	if body["cached"] != false {
		t.Fatalf("first response cached = %v", body["cached"])
	}
	if got := res.Header.Get("X-Powered-By"); got != waf.Author {
		t.Fatalf("x-powered-by = %q", got)
	}

	_, body = call(t, ts, "POST", "/solve", map[string]any{"url": "https://example.com/login"}, nil)
	if body["cached"] != true {
		t.Fatalf("second response cached = %v", body["cached"])
	}
	if calls.Load() != 1 {
		t.Fatalf("solver ran %d times, want 1", calls.Load())
	}

	// A different page on the same host shares the host key only when the
	// domain and proxy also match, which they do here.
	_, _ = call(t, ts, "GET", "/solve?url=https://example.com/other", nil, nil)
	if calls.Load() != 1 {
		t.Fatalf("same-host solve reran: %d", calls.Load())
	}

	_, body = call(t, ts, "GET", "/solve?url=https://other.example.org/login&profile=mac-chrome", nil, nil)
	if calls.Load() != 2 {
		t.Fatalf("new host did not solve: calls = %d", calls.Load())
	}
	if body["profile"] != "mac-chrome" {
		t.Fatalf("profile = %v", body["profile"])
	}
}

func TestTokenEndpoint(t *testing.T) {
	var calls atomic.Int32
	ts := newTestServer(t, okStub(&calls), "")

	res, body := call(t, ts, "POST", "/token", map[string]any{"url": "https://example.com/login"}, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %v", res.StatusCode, body)
	}
	if body["token"] != "token-abc" || body["reload"] != true {
		t.Fatalf("body = %v", body)
	}
	if _, ok := body["domain"]; ok {
		t.Fatalf("token response leaked fields: %v", body)
	}
}

func TestAPIKey(t *testing.T) {
	var calls atomic.Int32
	ts := newTestServer(t, okStub(&calls), "s3cret")

	res, body := call(t, ts, "POST", "/solve", map[string]any{"url": "https://example.com/login"}, nil)
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %v", res.StatusCode, body)
	}
	if body["code"] != "unauthorized" {
		t.Fatalf("code = %v", body["code"])
	}

	res, _ = call(t, ts, "POST", "/solve", map[string]any{"url": "https://example.com/login"}, map[string]string{"x-api-key": "wrong"})
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key status = %d", res.StatusCode)
	}

	res, body = call(t, ts, "POST", "/solve", map[string]any{"url": "https://example.com/login"}, map[string]string{"x-api-key": "s3cret"})
	if res.StatusCode != http.StatusOK || body["token"] != "token-abc" {
		t.Fatalf("status = %d, body = %v", res.StatusCode, body)
	}

	// Health stays open so probes do not need the key.
	res, _ = call(t, ts, "GET", "/health", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d", res.StatusCode)
	}
}

func TestValidation(t *testing.T) {
	var calls atomic.Int32
	ts := newTestServer(t, okStub(&calls), "")

	cases := []struct {
		name string
		body map[string]any
		want int
	}{
		{"missing url", map[string]any{}, http.StatusBadRequest},
		{"wrong scheme", map[string]any{"url": "ftp://example.com/x"}, http.StatusBadRequest},
		{"relative", map[string]any{"url": "/login"}, http.StatusBadRequest},
		{"credentials", map[string]any{"url": "https://u:p@example.com/x"}, http.StatusBadRequest},
		{"unknown profile", map[string]any{"url": "https://example.com/x", "profile": "netscape"}, http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, body := call(t, ts, "POST", "/solve", c.body, nil)
			if res.StatusCode != c.want {
				t.Fatalf("status = %d, want %d (%v)", res.StatusCode, c.want, body)
			}
			if body["code"] != "bad_request" {
				t.Fatalf("code = %v", body["code"])
			}
		})
	}

	res, _ := call(t, ts, "POST", "/solve", nil, nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty body status = %d", res.StatusCode)
	}
}

func TestErrorMapping(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"no challenge", waf.ErrNoChallenge, http.StatusUnprocessableEntity, "no_challenge"},
		{"unsupported", waf.ErrUnsupportedPoW, http.StatusUnprocessableEntity, "unsupported_pow"},
		{"no token", waf.ErrNoToken, http.StatusBadGateway, "no_token"},
		{"timeout", context.DeadlineExceeded, http.StatusGatewayTimeout, "timeout"},
		{"upstream", &waf.StatusError{Op: "verify", Status: 403, Body: "denied"}, http.StatusBadGateway, "upstream_status"},
		{"unknown", errors.New("boom"), http.StatusInternalServerError, "solve_failed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ts := newTestServer(t, func(context.Context, string, waf.Options) (*waf.Result, error) {
				return nil, c.err
			}, "")
			res, body := call(t, ts, "POST", "/solve", map[string]any{"url": "https://example.com/login"}, nil)
			if res.StatusCode != c.status {
				t.Fatalf("status = %d, want %d", res.StatusCode, c.status)
			}
			if body["code"] != c.code {
				t.Fatalf("code = %v, want %s", body["code"], c.code)
			}
			if body["success"] != false {
				t.Fatalf("success = %v", body["success"])
			}
		})
	}
}

func TestHealthAndDevices(t *testing.T) {
	var calls atomic.Int32
	ts := newTestServer(t, okStub(&calls), "")

	res, body := call(t, ts, "GET", "/health", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d", res.StatusCode)
	}
	if body["status"] != "ok" || body["author"] != waf.Author || body["version"] != "test" {
		t.Fatalf("health = %v", body)
	}

	res, body = call(t, ts, "GET", "/devices", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("devices status = %d", res.StatusCode)
	}
	profiles, ok := body["profiles"].([]any)
	if !ok || len(profiles) != 4 {
		t.Fatalf("profiles = %v", body["profiles"])
	}
	first := profiles[0].(map[string]any)
	if first["tag"] != "windows-chrome" {
		t.Fatalf("first profile = %v", first["tag"])
	}
	if first["screenInfo"] != "1920-1080-1080-24-*-*-*" {
		t.Fatalf("screenInfo = %v", first["screenInfo"])
	}
}

func TestIndex(t *testing.T) {
	var calls atomic.Int32
	ts := newTestServer(t, okStub(&calls), "")

	res, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if !bytes.Contains(raw, []byte("aws-waf-full-reverse")) || !bytes.Contains(raw, []byte(waf.Author)) {
		t.Fatalf("index page missing branding")
	}
}

func TestUnknownRoute(t *testing.T) {
	var calls atomic.Int32
	ts := newTestServer(t, okStub(&calls), "")

	res, _ := call(t, ts, "GET", "/nope", nil, nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", res.StatusCode)
	}
}

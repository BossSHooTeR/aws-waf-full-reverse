package waf

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// buildHTTPClient returns a client with a cookie jar, connection reuse and
// optional proxy support. The jar matters: aws-waf-token set on the page host
// is picked up from there when a verify response is missing the body token.
func buildHTTPClient(opts Options) (*http.Client, error) {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	if err := applyProxy(tr, opts.Proxy); err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("waf: cookie jar: %w", err)
	}
	return &http.Client{
		Transport: tr,
		Jar:       jar,
		Timeout:   opts.Timeout,
	}, nil
}

// applyProxy accepts the four shapes people actually paste into configs:
//
//	http://user:pass@host:port
//	https://user:pass@host:port
//	socks5://user:pass@host:port
//	host:port  or  host:port:user:pass
//
// IPv6 literals must be given in URL form, because the colon-separated form is
// ambiguous.
func applyProxy(tr *http.Transport, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if !strings.Contains(raw, "://") {
		raw = normaliseProxy(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("waf: proxy %q: %w", raw, err)
	}
	if u.Host == "" {
		return fmt.Errorf("waf: proxy %q has no host", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		tr.Proxy = http.ProxyURL(u)
	case "socks5", "socks5h":
		var auth *xproxy.Auth
		if u.User != nil {
			pass, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: pass}
		}
		dialer, err := xproxy.SOCKS5("tcp", u.Host, auth, xproxy.Direct)
		if err != nil {
			return fmt.Errorf("waf: socks5 proxy: %w", err)
		}
		if cd, ok := dialer.(xproxy.ContextDialer); ok {
			tr.DialContext = cd.DialContext
		} else {
			tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			}
		}
	default:
		return fmt.Errorf("waf: unsupported proxy scheme %q", u.Scheme)
	}
	return nil
}

// normaliseProxy turns the compact host:port[:user:pass] form into a URL.
func normaliseProxy(raw string) string {
	parts := strings.Split(raw, ":")
	switch len(parts) {
	case 2:
		return "http://" + parts[0] + ":" + parts[1]
	case 4:
		return "http://" + url.UserPassword(parts[2], parts[3]).String() + "@" + parts[0] + ":" + parts[1]
	default:
		return "http://" + raw
	}
}

type httpResult struct {
	Status int
	Header http.Header
	Body   []byte
	URL    string
}

// fetch performs one bounded request. Every response is size-limited: a
// hostile or broken endpoint should not be able to exhaust memory.
func (s *Solver) fetch(ctx context.Context, method, rawURL string, headers map[string]string, body []byte, limit int64) (*httpResult, error) {
	if limit <= 0 {
		limit = 4 << 20
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return nil, fmt.Errorf("waf: build request %s: %w", rawURL, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if body != nil {
		req.Header.Set("content-length", fmt.Sprintf("%d", len(body)))
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("waf: %s %s: %w", method, rawURL, err)
	}
	defer resp.Body.Close()

	buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("waf: read %s: %w", rawURL, err)
	}
	if int64(len(buf)) > limit {
		return nil, fmt.Errorf("waf: response from %s exceeds %d bytes", rawURL, limit)
	}
	return &httpResult{
		Status: resp.StatusCode,
		Header: resp.Header,
		Body:   buf,
		URL:    resp.Request.URL.String(),
	}, nil
}

func bodySnippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	const max = 200
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

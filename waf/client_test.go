package waf

import (
	"net/http"
	"testing"
)

func TestNormaliseProxy(t *testing.T) {
	cases := map[string]string{
		"1.2.3.4:8080":           "http://1.2.3.4:8080",
		"1.2.3.4:8080:user:pass": "http://user:pass@1.2.3.4:8080",
		"user:pass@1.2.3.4:8080": "http://user:pass@1.2.3.4:8080",
	}
	for in, want := range cases {
		if got := normaliseProxy(in); got != want {
			t.Errorf("normaliseProxy(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestApplyProxyHTTP(t *testing.T) {
	tr := &http.Transport{}
	if err := applyProxy(tr, "1.2.3.4:8080:user:pass"); err != nil {
		t.Fatal(err)
	}
	if tr.Proxy == nil {
		t.Fatal("proxy not set")
	}
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	u, err := tr.Proxy(req)
	if err != nil {
		t.Fatal(err)
	}
	if u.String() != "http://user:pass@1.2.3.4:8080" {
		t.Fatalf("proxy url = %s", u)
	}
}

func TestApplyProxySOCKS5(t *testing.T) {
	tr := &http.Transport{}
	if err := applyProxy(tr, "socks5://user:pass@1.2.3.4:1080"); err != nil {
		t.Fatal(err)
	}
	if tr.DialContext == nil {
		t.Fatal("socks5 did not replace the dialer")
	}
	if tr.Proxy != nil {
		t.Fatal("socks5 also set an HTTP proxy")
	}
}

func TestApplyProxyRejectsUnknownScheme(t *testing.T) {
	tr := &http.Transport{}
	if err := applyProxy(tr, "ftp://1.2.3.4:21"); err == nil {
		t.Fatal("ftp proxy was accepted")
	}
}

func TestApplyProxyEmptyIsNoop(t *testing.T) {
	tr := &http.Transport{}
	if err := applyProxy(tr, "  "); err != nil {
		t.Fatal(err)
	}
	if tr.Proxy != nil {
		t.Fatal("empty proxy set a value")
	}
}

func TestBuildHTTPClientHasJar(t *testing.T) {
	c, err := buildHTTPClient(Options{Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	if c.Jar == nil {
		t.Fatal("client has no cookie jar")
	}
	if c.Timeout == 0 {
		t.Fatal("client has no timeout")
	}
}

package waf

import (
	"net/url"
	"testing"
)

func TestNormalizeLocation(t *testing.T) {
	cases := map[string]string{
		"https://example.com":             "https://example.com/",
		"https://example.com/":            "https://example.com/",
		"https://example.com/login":       "https://example.com/login/",
		"https://example.com/login/":      "https://example.com/login/",
		"https://example.com/login?x=1":   "https://example.com/login/?x=1",
		"https://example.com/login#step2": "https://example.com/login/",
	}
	for in, want := range cases {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := normalizeLocation(u); got != want {
			t.Errorf("normalizeLocation(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestPageRequestHeaders(t *testing.T) {
	p := mustProfile(t)
	h := pageRequestHeaders(p)

	if h["user-agent"] != p.UserAgent {
		t.Fatal("user agent missing")
	}
	if h["sec-ch-ua"] != p.Brands {
		t.Fatal("client hints missing")
	}
	if h["sec-ch-ua-platform"] != `"Windows"` {
		t.Fatalf("platform = %s", h["sec-ch-ua-platform"])
	}
	if h["sec-fetch-site"] != "none" {
		t.Fatalf("navigation sec-fetch-site = %s", h["sec-fetch-site"])
	}
	if h["accept-language"] != p.AcceptLanguage {
		t.Fatal("accept-language missing")
	}
}

func TestScriptRequestHeaders(t *testing.T) {
	p := mustProfile(t)
	h := scriptRequestHeaders(p, "https://example.com/login")
	if h["sec-fetch-dest"] != "script" {
		t.Fatalf("sec-fetch-dest = %s", h["sec-fetch-dest"])
	}
	if h["sec-fetch-mode"] != "no-cors" {
		t.Fatalf("sec-fetch-mode = %s", h["sec-fetch-mode"])
	}
	if h["referer"] != "https://example.com/login" {
		t.Fatalf("referer = %s", h["referer"])
	}
	if h["accept"] != "*/*" {
		t.Fatalf("accept = %s", h["accept"])
	}
}

func TestAPIRequestHeaders(t *testing.T) {
	p := mustProfile(t)

	cross := apiRequestHeaders(p, "https://example.com/login", false)
	if cross["origin"] != "https://example.com" {
		t.Fatalf("origin = %s", cross["origin"])
	}
	if cross["referer"] != "https://example.com/login" {
		t.Fatalf("referer = %s", cross["referer"])
	}
	if cross["sec-fetch-site"] != "cross-site" {
		t.Fatalf("sec-fetch-site = %s", cross["sec-fetch-site"])
	}

	same := apiRequestHeaders(p, "https://example.com/login", true)
	if same["sec-fetch-site"] != "same-origin" {
		t.Fatalf("same-origin site = %s", same["sec-fetch-site"])
	}
}

func TestMobileHint(t *testing.T) {
	android, err := ProfileByTag("android-chrome")
	if err != nil {
		t.Fatal(err)
	}
	if got := mobileValue(android); got != "?1" {
		t.Fatalf("android sec-ch-ua-mobile = %s", got)
	}
	if got := mobileValue(mustProfile(t)); got != "?0" {
		t.Fatalf("desktop sec-ch-ua-mobile = %s", got)
	}
}

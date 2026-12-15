package waf

import (
	"net/url"
	"strings"
)

// pageRequestHeaders are the headers a Chrome navigation carries. They matter
// less than the token math, but a missing sec-ch-ua on a UA that claims Chrome
// is a free signal for the scorer.
func pageRequestHeaders(p Profile) map[string]string {
	return map[string]string{
		"accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
		"accept-language":           p.AcceptLanguage,
		"cache-control":             "no-cache",
		"pragma":                    "no-cache",
		"priority":                  "u=0, i",
		"sec-ch-ua":                 p.Brands,
		"sec-ch-ua-mobile":          mobileValue(p),
		"sec-ch-ua-platform":        quoted(p.Platform),
		"sec-fetch-dest":            "document",
		"sec-fetch-mode":            "navigate",
		"sec-fetch-site":            "none",
		"sec-fetch-user":            "?1",
		"upgrade-insecure-requests": "1",
		"user-agent":                p.UserAgent,
	}
}

// scriptRequestHeaders are the headers for the same-origin script scan. A
// subresource fetch is not a navigation, and sec-fetch-dest is one of the
// cheapest places to be caught pretending otherwise.
func scriptRequestHeaders(p Profile, pageURL string) map[string]string {
	return map[string]string{
		"accept":             "*/*",
		"accept-language":    p.AcceptLanguage,
		"cache-control":      "no-cache",
		"pragma":             "no-cache",
		"priority":           "u=1, i",
		"referer":            pageURL,
		"sec-ch-ua":          p.Brands,
		"sec-ch-ua-mobile":   mobileValue(p),
		"sec-ch-ua-platform": quoted(p.Platform),
		"sec-fetch-dest":     "script",
		"sec-fetch-mode":     "no-cors",
		"sec-fetch-site":     "same-origin",
		"user-agent":         p.UserAgent,
	}
}

// apiRequestHeaders are the headers on the inputs and verify calls. The origin
// stays at the page origin even when the challenge is hosted on
// token.awswaf.com, which is exactly what the page does.
func apiRequestHeaders(p Profile, pageURL string, sameOriginChal bool) map[string]string {
	site := "cross-site"
	if sameOriginChal {
		site = "same-origin"
	}
	return map[string]string{
		"accept":             "*/*",
		"accept-language":    p.AcceptLanguage,
		"cache-control":      "no-cache",
		"ect":                "4g",
		"origin":             originOf(pageURL),
		"pragma":             "no-cache",
		"priority":           "u=1, i",
		"referer":            pageURL,
		"sec-ch-ua":          p.Brands,
		"sec-ch-ua-mobile":   mobileValue(p),
		"sec-ch-ua-platform": quoted(p.Platform),
		"sec-fetch-dest":     "empty",
		"sec-fetch-mode":     "cors",
		"sec-fetch-site":     site,
		"user-agent":         p.UserAgent,
	}
}

func originOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return rawURL
	}
	return u.Scheme + "://" + u.Host
}

// normalizeLocation renders the page URL the way document.location.href does in
// the challenge's view: no fragment, and a trailing slash on the path. The slash
// goes before the query string, never after it.
func normalizeLocation(u *url.URL) string {
	loc := *u
	loc.Fragment = ""
	if !strings.HasSuffix(loc.Path, "/") {
		loc.Path += "/"
	}
	return loc.String()
}

func mobileValue(p Profile) string {
	if p.Mobile {
		return "?1"
	}
	return "?0"
}

func quoted(s string) string {
	return `"` + s + `"`
}

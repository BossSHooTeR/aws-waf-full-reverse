package waf

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../source/sample_page.html")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return b
}

func TestParseGoku(t *testing.T) {
	g := parseGoku(fixture(t))
	if g == nil {
		t.Fatal("gokuProps not found")
	}
	if g.Key != DefaultKeyHex {
		t.Fatalf("key = %s", g.Key)
	}
	if g.IV != "00112233445566778899aabb" {
		t.Fatalf("iv = %s", g.IV)
	}
	if !strings.HasPrefix(g.Context, "eyJ2ZXJzaW9u") {
		t.Fatalf("context = %s", g.Context)
	}
	if !strings.Contains(string(g.Raw), `"rnd":"a8f3c1"`) {
		t.Fatalf("raw lost fields: %s", g.Raw)
	}
}

func TestParseGokuHandlesBracesInStrings(t *testing.T) {
	page := []byte(`<script>window.gokuProps = {"key":"k","context":"a{b}c","iv":"i"};</script>`)
	g := parseGoku(page)
	if g == nil {
		t.Fatal("not parsed")
	}
	if g.Context != "a{b}c" {
		t.Fatalf("context = %q", g.Context)
	}
}

func TestParseGokuSkipsEarlierMentions(t *testing.T) {
	page := []byte(`<script>
// gokuProps is assigned below; see window.gokuProps == null check for legacy
if (window.gokuProps === undefined) { /* no challenge */ }
window.gokuProps = {"key":"k","iv":"00112233445566778899aabb"};
</script>`)
	g := parseGoku(page)
	if g == nil {
		t.Fatal("assignment after earlier mentions was not found")
	}
	if g.Key != "k" {
		t.Fatalf("key = %q", g.Key)
	}
}

func TestParseCookieDomains(t *testing.T) {
	got := parseCookieDomains(fixture(t))
	if len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("domains = %v", got)
	}
}

func TestFindChallengeRef(t *testing.T) {
	ref, ok := findChallengeRef(fixture(t))
	if !ok {
		t.Fatal("challenge not found")
	}
	want := "https://d6c86bf421eb.7cb16d03.eu-central-1.token.awswaf.com/d6c86bf421eb/19f56c6ee507/baddf11a6a77"
	if ref != want {
		t.Fatalf("ref = %s\nwant %s", ref, want)
	}

	same, ok := findChallengeRef([]byte(`<a href="/__challenge_x/0123456789abcdef/0123456789abcdef">x</a>`))
	if !ok || same != "/__challenge_x/0123456789abcdef/0123456789abcdef" {
		t.Fatalf("same-origin ref = %q, %v", same, ok)
	}
}

func TestTrimChallengeRef(t *testing.T) {
	cases := map[string]string{
		"https://h.token.awswaf.com/a/b/c/challenge.js":     "https://h.token.awswaf.com/a/b/c",
		"https://h.token.awswaf.com/a/b/c/challenge.js?v=1": "https://h.token.awswaf.com/a/b/c",
		"/__challenge_x/0123456789abcdef/0123456789abcdef/": "/__challenge_x/0123456789abcdef/0123456789abcdef",
	}
	for in, want := range cases {
		if got := trimChallengeRef(in); got != want {
			t.Errorf("trim(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	if !sameOrigin("https://example.com/a", "https://example.com/login") {
		t.Fatal("same host reported as different origin")
	}
	if sameOrigin("https://token.awswaf.com/a", "https://example.com/login") {
		t.Fatal("different host reported as same origin")
	}
	if sameOrigin("http://example.com/a", "https://example.com/a") {
		t.Fatal("scheme difference ignored")
	}
	if !sameOrigin("https://example.com:443/a", "https://example.com/a") {
		t.Fatal("default port treated as a different origin")
	}
	if sameOrigin("https://example.com:8443/a", "https://example.com/a") {
		t.Fatal("explicit port difference ignored")
	}
}

func TestDiscoverSameOriginMount(t *testing.T) {
	challenge := "/__challenge_x/0123456789abcdef/0123456789abcdef"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("content-type", "text/html")
		fmt.Fprintf(w, `<html><head><script>window.gokuProps = {"key":"%s"};</script></head><body><script src="%s/challenge.js"></script></body></html>`, DefaultKeyHex, challenge)
	}))
	defer ts.Close()

	s := testSolver(t, ts)
	ch, err := s.discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ch.URL != ts.URL+challenge {
		t.Fatalf("url = %s", ch.URL)
	}
	if !ch.SameOrigin {
		t.Fatal("same-origin mount reported as external")
	}
	if ch.Goku == nil || ch.Goku.Key != DefaultKeyHex {
		t.Fatal("gokuProps not carried through discovery")
	}
}

func TestDiscoverFindsChallengeInScript(t *testing.T) {
	const tokenURL = "https://abc123.eu-central-1.token.awswaf.com/abc123/def456/0123/challenge.js"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			fmt.Fprint(w, `<html><head><script src="/static/app.js"></script></head><body></body></html>`)
		case "/static/app.js":
			fmt.Fprintf(w, `var u=%q;load(u);`, tokenURL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	s := testSolver(t, ts)
	ch, err := s.discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := "https://abc123.eu-central-1.token.awswaf.com/abc123/def456/0123"
	if ch.URL != want {
		t.Fatalf("url = %s, want %s", ch.URL, want)
	}
	if ch.SameOrigin {
		t.Fatal("external token host marked same-origin")
	}
}

func TestDiscoverWithoutChallenge(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body>nothing here</body></html>`)
	}))
	defer ts.Close()

	s := testSolver(t, ts)
	_, err := s.discover(context.Background())
	if !errors.Is(err, ErrNoChallenge) {
		t.Fatalf("err = %v, want ErrNoChallenge", err)
	}
}

// testSolver builds a solver pinned at the test server and performs the URL
// setup that Solve normally does.
func testSolver(t *testing.T, ts *httptest.Server) *Solver {
	t.Helper()
	s, err := NewSolver(Options{HTTPClient: ts.Client()})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	s.pageURL = u
	s.pageURLStr = u.String()
	return s
}

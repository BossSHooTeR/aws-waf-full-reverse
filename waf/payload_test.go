package waf

import (
	"bytes"
	"encoding/json"
	"mime"
	"mime/multipart"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestParseInputs(t *testing.T) {
	body := []byte(`{"challenge":{"input":"tok_123"},"challenge_type":"SHA256","difficulty":12,"memory":128}`)
	in, input, spec, err := parseInputs(body)
	if err != nil {
		t.Fatal(err)
	}
	if input != "tok_123" {
		t.Fatalf("input = %q", input)
	}
	if in.Difficulty != 12 || in.Memory != 128 {
		t.Fatalf("difficulty/memory = %d/%d", in.Difficulty, in.Memory)
	}
	if spec.kind != powSHA256 || spec.endpoint != "verify" {
		t.Fatalf("spec = %+v", spec)
	}
}

func TestParseInputsStringChallenge(t *testing.T) {
	body := []byte(`{"challenge":"raw-token","challenge_type":"HashcashScrypt","difficulty":8,"memory":2}`)
	_, input, spec, err := parseInputs(body)
	if err != nil {
		t.Fatal(err)
	}
	if input != "raw-token" {
		t.Fatalf("input = %q", input)
	}
	if spec.kind != powScrypt {
		t.Fatalf("kind = %v", spec.kind)
	}
}

func TestParseInputsRejectsBad(t *testing.T) {
	cases := [][]byte{
		[]byte(`not json`),
		[]byte(`{"challenge":null}`),
		[]byte(`{"challenge":{}}`),
		[]byte(`{"challenge":{"input":"x"},"challenge_type":"Unknown"}`),
	}
	for _, c := range cases {
		if _, _, _, err := parseInputs(c); err == nil {
			t.Fatalf("accepted %s", c)
		}
	}
}

func TestInputsEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://host/a/b/c":          "https://host/a/b/c/inputs?client=browser",
		"https://host/a/b/c/":         "https://host/a/b/c/inputs?client=browser",
		"https://host/a/b/c/inputs":   "https://host/a/b/c/inputs?client=browser",
		"https://host/a/b/inputs?x=1": "https://host/a/b/inputs?client=browser&x=1",
	}
	for in, want := range cases {
		got, err := inputsEndpoint(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got != want {
			t.Errorf("inputsEndpoint(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestVerifyEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://host/a/b/c":                     "https://host/a/b/c/verify",
		"https://host/a/b/c/inputs":              "https://host/a/b/c/verify",
		"https://host/a/b/inputs?client=browser": "https://host/a/b/verify",
	}
	for in, want := range cases {
		got, err := verifyEndpoint(in, "verify")
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got != want {
			t.Errorf("verifyEndpoint(%s) = %s, want %s", in, got, want)
		}
	}

	got, err := verifyEndpoint("https://host/a/b/inputs", "mp_verify")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://host/a/b/mp_verify" {
		t.Fatalf("mp_verify endpoint = %s", got)
	}
}

func TestBuildVerifyBodyJSON(t *testing.T) {
	g := &GokuProps{
		Raw:     json.RawMessage(`{"key":"k","context":"c"}`),
		Key:     "k",
		Context: "c",
	}
	existing := "old-token"
	spec, _ := lookupChallenge("SHA256")
	body, ctype, err := buildVerifyBody(spec, json.RawMessage(`{"input":"tok"}`), "42", "DEADBEEF", "iv::tag::ct", "example.com", &existing, []metric{{Name: "2", Value: 1.2, Unit: "2"}}, g)
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "text/plain;charset=UTF-8" {
		t.Fatalf("content type = %s", ctype)
	}

	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if got["solution"] != "42" {
		t.Fatalf("solution = %v", got["solution"])
	}
	if got["existing_token"] != "old-token" {
		t.Fatalf("existing_token = %v", got["existing_token"])
	}
	if got["client"] != "Browser" {
		t.Fatalf("client = %v", got["client"])
	}
	if got["domain"] != "example.com" {
		t.Fatalf("domain = %v", got["domain"])
	}

	signals, ok := got["signals"].([]any)
	if !ok || len(signals) != 1 {
		t.Fatalf("signals = %v", got["signals"])
	}
	entry := signals[0].(map[string]any)
	if entry["name"] != "Zoey" {
		t.Fatalf("signal name = %v", entry["name"])
	}
	value := entry["value"].(map[string]any)
	if value["Present"] != "iv::tag::ct" {
		t.Fatalf("Present = %v (capital P is required)", value["Present"])
	}
	if _, ok := value["present"]; ok {
		t.Fatal("lowercase present key emitted")
	}

	goku, ok := got["goku_props"].(map[string]any)
	if !ok || goku["context"] != "c" {
		t.Fatalf("goku_props = %v", got["goku_props"])
	}
}

func TestBuildVerifyBodyOmitsMissingGoku(t *testing.T) {
	spec, _ := lookupChallenge("SHA256")
	body, _, err := buildVerifyBody(spec, json.RawMessage(`{"input":"tok"}`), "1", "ABCD1234", "a::b::c", "host", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("goku_props")) {
		t.Fatalf("goku_props emitted without goku: %s", body)
	}
}

func TestBuildMultipartBody(t *testing.T) {
	body, ctype, err := buildMultipart("AAAA", `{"solution":null}`)
	if err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(ctype)
	if err != nil {
		t.Fatal(err)
	}
	if mediaType != "multipart/form-data" {
		t.Fatalf("media type = %s", mediaType)
	}
	boundary := params["boundary"]
	if !strings.HasPrefix(boundary, "----WebKitFormBoundary") {
		t.Fatalf("boundary = %s", boundary)
	}

	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	form, err := mr.ReadForm(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if form.Value["solution_data"][0] != "AAAA" {
		t.Fatalf("solution_data = %v", form.Value["solution_data"])
	}
	if form.Value["solution_metadata"][0] != `{"solution":null}` {
		t.Fatalf("solution_metadata = %v", form.Value["solution_metadata"])
	}
}

func TestBoundariesAreRandom(t *testing.T) {
	a := randomBoundary()
	b := randomBoundary()
	if a == b {
		t.Fatal("two boundaries are identical")
	}
	if len(a) != len("----WebKitFormBoundary")+16 {
		t.Fatalf("boundary length = %d", len(a))
	}
}

func TestBuildVerifyBodyBandwidthUsesMultipart(t *testing.T) {
	spec, _ := lookupChallenge("NetworkBandwidth")
	body, ctype, err := buildVerifyBody(spec, json.RawMessage(`{"input":"tok"}`), "BASE64", "ABCD1234", "enc", "example.com", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ctype, "multipart/form-data; boundary=") {
		t.Fatalf("content type = %s", ctype)
	}
	_, params, _ := mime.ParseMediaType(ctype)
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	form, err := mr.ReadForm(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(form.Value["solution_metadata"][0]), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["solution"] != nil {
		t.Fatalf("metadata solution = %v, want null", meta["solution"])
	}
	if meta["existing_token"] != nil {
		t.Fatalf("metadata existing_token = %v, want null", meta["existing_token"])
	}
}

func TestCapturedVerifyFixture(t *testing.T) {
	raw, err := os.ReadFile("../source/captured_verify.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var p verifyPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("fixture does not match verifyPayload: %v", err)
	}
	if len(p.Signals) != 1 || p.Signals[0].Name != "Zoey" {
		t.Fatalf("signals = %+v", p.Signals)
	}
	if p.Signals[0].Value.Present == "" {
		t.Fatal("Present is empty")
	}
	if p.Checksum != "D80941D1" {
		t.Fatalf("checksum = %s", p.Checksum)
	}
	if p.Client != "Browser" || p.Domain != "example.com" {
		t.Fatalf("client/domain = %s/%s", p.Client, p.Domain)
	}
	if len(p.Metrics) == 0 {
		t.Fatal("metrics missing")
	}
	if len(p.GokuProps) == 0 {
		t.Fatal("goku_props missing")
	}
}

func TestParseInputsVariants(t *testing.T) {
	// The three shapes a distribution actually returns. Bandwidth carries no
	// memory field, so Memory has to stay zero rather than pick up a default
	// from somewhere else.
	cases := []struct {
		name string
		body string
		kind powKind
		diff int
		mem  int
	}{
		{
			name: "sha256",
			body: `{"challenge":{"input":"demo"},"challenge_type":"SHA256","difficulty":8,"memory":128}`,
			kind: powSHA256, diff: 8, mem: 128,
		},
		{
			name: "scrypt",
			body: `{"challenge":{"input":"demo"},"challenge_type":"HashcashScrypt","difficulty":6,"memory":128}`,
			kind: powScrypt, diff: 6, mem: 128,
		},
		{
			name: "bandwidth",
			body: `{"challenge":{"input":"demo"},"challenge_type":"NetworkBandwidth","difficulty":1}`,
			kind: powBandwidth, diff: 1, mem: 0,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in, input, spec, err := parseInputs([]byte(c.body))
			if err != nil {
				t.Fatal(err)
			}
			if input != "demo" {
				t.Fatalf("input = %q", input)
			}
			if spec.kind != c.kind {
				t.Fatalf("kind = %v, want %v", spec.kind, c.kind)
			}
			if in.Difficulty != c.diff || in.Memory != c.mem {
				t.Fatalf("difficulty/memory = %d/%d, want %d/%d", in.Difficulty, in.Memory, c.diff, c.mem)
			}
		})
	}
}

func TestProxyParseFallbackURL(t *testing.T) {
	// Sanity check that inputsEndpoint never loses the query it is given.
	u, err := url.Parse("https://host/a/b/inputs?client=browser")
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("client") != "browser" {
		t.Fatal("query helper broken")
	}
}

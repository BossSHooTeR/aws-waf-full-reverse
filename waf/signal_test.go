package waf

import (
	"encoding/json"
	"math/rand"
	"testing"
	"time"
)

func TestBuildMetricsShape(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	ms, fp := buildMetrics(rng, false)

	if want := len(collectors) + 8; len(ms) != want {
		t.Fatalf("metrics = %d, want %d", len(ms), want)
	}
	if ms[0].Name != "2" {
		t.Fatalf("first metric = %s", ms[0].Name)
	}
	if ms[len(ms)-1].Name != "8" {
		t.Fatalf("last metric = %s", ms[len(ms)-1].Name)
	}
	if len(fp) != len(collectors) {
		t.Fatalf("fp map = %d keys, want %d", len(fp), len(collectors))
	}
	if ms[1].Name != "100" {
		t.Fatalf("collector mid = %s", ms[1].Name)
	}
}

func TestMetricsTokenFlag(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	ms, _ := buildMetrics(rng, true)
	var found bool
	for _, m := range ms {
		if m.Name == "7" {
			found = true
			if m.Value != 1 {
				t.Fatalf("metric 7 = %v, want 1", m.Value)
			}
			if m.Unit != "4" {
				t.Fatalf("metric 7 unit = %s", m.Unit)
			}
		}
	}
	if !found {
		t.Fatal("metric 7 missing")
	}
}

func TestAddTimingMetrics(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	ms, _ := buildMetrics(rng, false)
	out := addTimingMetrics(ms, rng)
	if len(out) != len(ms)+3 {
		t.Fatalf("len = %d, want %d", len(out), len(ms)+3)
	}
	last := out[len(out)-1]
	if last.Name != "ChallengeExpiredRetryBucket" || last.Value != 1 {
		t.Fatalf("last metric = %+v", last)
	}
}

func TestBuildSignal(t *testing.T) {
	p, err := ProfileByTag("windows-chrome")
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(3))
	_, fp := buildMetrics(rng, false)
	now := time.Unix(1_700_000_000, 0)

	s := buildSignal(p, rng, "https://example.com/login/", fp, now)
	if s.ScreenInfo != "1920-1080-1080-24-*-*-*" {
		t.Fatalf("screenInfo = %s", s.ScreenInfo)
	}
	if s.UserAgent != p.UserAgent {
		t.Fatal("user agent mismatch")
	}
	if s.Location != "https://example.com/login/" {
		t.Fatalf("location = %s", s.Location)
	}
	if len(s.Canvas.HistogramBins) != len(canvasBins) {
		t.Fatalf("bins = %d, want %d", len(s.Canvas.HistogramBins), len(canvasBins))
	}
	for i, b := range s.Canvas.HistogramBins {
		if b < 1 {
			t.Fatalf("bin %d = %d", i, b)
		}
	}
	if s.Canvas.Hash < 100000000 || s.Canvas.Hash > 999999999 {
		t.Fatalf("canvas hash = %d", s.Canvas.Hash)
	}
	if s.Start != now.UnixMilli() || s.End != now.UnixMilli()+1 {
		t.Fatalf("start/end = %d/%d", s.Start, s.End)
	}
	if s.Version != signalVersion {
		t.Fatalf("version = %s", s.Version)
	}
	if len(s.ID) != 36 {
		t.Fatalf("id = %q", s.ID)
	}
	if s.Capabilities.JS.Touch {
		t.Fatal("desktop profile reports touch support")
	}

	body, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var round map[string]any
	if err := json.Unmarshal(body, &round); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"metrics", "canvas", "capabilities", "gpu", "crypto", "location", "userAgent"} {
		if _, ok := round[key]; !ok {
			t.Fatalf("marshalled signal lost %q", key)
		}
	}
}

func TestSignalIsReproducibleWithSeed(t *testing.T) {
	p, _ := ProfileByTag("linux-chrome")
	a := rand.New(rand.NewSource(42))
	b := rand.New(rand.NewSource(42))
	_, fpA := buildMetrics(a, false)
	_, fpB := buildMetrics(b, false)
	sa := buildSignal(p, a, "https://x/", fpA, time.Unix(5, 0))
	sb := buildSignal(p, b, "https://x/", fpB, time.Unix(5, 0))
	if sa.Canvas.Hash != sb.Canvas.Hash {
		t.Fatal("same seed produced different canvas hashes")
	}
	for i := range sa.Canvas.HistogramBins {
		if sa.Canvas.HistogramBins[i] != sb.Canvas.HistogramBins[i] {
			t.Fatalf("bin %d differs", i)
		}
	}
}

func TestUUIDShape(t *testing.T) {
	seen := make(map[string]bool, 100)
	for i := 0; i < 100; i++ {
		id := newUUID()
		if len(id) != 36 {
			t.Fatalf("id = %q", id)
		}
		if id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
			t.Fatalf("id = %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate id %s", id)
		}
		seen[id] = true
	}
}

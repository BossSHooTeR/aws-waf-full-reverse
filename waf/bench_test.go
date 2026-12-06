package waf

import (
	"context"
	"encoding/hex"
	"math/rand"
	"testing"
	"time"
)

// The hot path of a solve is not the network. It is: build the signal, marshal
// it, CRC32 it, seal it, then the PoW. These benchmarks keep an eye on the
// pieces that would silently regress, mostly the JSON and the crypto.

func benchSuite(b *testing.B) *Suite {
	b.Helper()
	key, err := hex.DecodeString(DefaultKeyHex)
	if err != nil {
		b.Fatal(err)
	}
	return &Suite{key: key}
}

func benchSignal(b *testing.B) (signal, []byte, Profile) {
	b.Helper()
	p, err := ProfileByTag("windows-chrome")
	if err != nil {
		b.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	_, fp := buildMetrics(rng, false)
	sig := buildSignal(p, rng, "https://example.com/login/", fp, time.Unix(1730000000, 0))
	raw, err := signalJSON(sig)
	if err != nil {
		b.Fatal(err)
	}
	return sig, raw, p
}

func BenchmarkSeal(b *testing.B) {
	s := benchSuite(b)
	_, raw, _ := benchSignal(b)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Encoding is done outside the loop on purpose: the seal covers the
		// exact bytes and a fresh nonce per call is what the page does.
		if _, err := s.Seal(string(raw)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpen(b *testing.B) {
	s := benchSuite(b)
	_, raw, _ := benchSignal(b)
	sealed, err := s.Seal(string(raw))
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(sealed)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Open(sealed); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncodeAndSeal(b *testing.B) {
	s := benchSuite(b)
	sig, raw, _ := benchSignal(b)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		encoded, _, err := s.Encode(sig)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := s.Seal(encoded); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildSignal(b *testing.B) {
	p, err := ProfileByTag("mac-chrome")
	if err != nil {
		b.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, fp := buildMetrics(rng, false)
		sig := buildSignal(p, rng, "https://example.com/login/", fp, time.Unix(1730000000, 0))
		if _, err := signalJSON(sig); err != nil {
			b.Fatal(err)
		}
	}
}

// SHA256 at difficulty 8 is 256 expected hashes, so b.N stays cheap and the
// number stays comparable between runs.
func BenchmarkSolveSHA256(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := solveSHA256(context.Background(), "bench-challenge", "0123ABCD", 8, 1, maxIterations); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildMultipart(b *testing.B) {
	meta := `{"challenge":{"input":"x"},"client":"Browser","domain":"example.com"}`
	answer := make([]byte, 1024)
	b.SetBytes(int64(len(meta) + len(answer)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := buildMultipart(string(answer), meta); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPoolHit(b *testing.B) {
	p := NewPool(time.Minute, time.Minute, 64)
	fn := func(context.Context) (*Result, error) { return &Result{Token: "t"}, nil }
	if _, _, err := p.Do(context.Background(), "k", fn); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, cached, err := p.Do(context.Background(), "k", fn); err != nil || !cached {
			b.Fatalf("cached=%v err=%v", cached, err)
		}
	}
}

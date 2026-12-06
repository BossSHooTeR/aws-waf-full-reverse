package waf

import (
	"encoding/hex"
	"strings"
	"testing"
)

// The parser is the only place where attacker-shaped input (a hostile token
// host, an intercepted response, a hand-edited capture) reaches real code, so it
// gets a fuzz target instead of a handful of hand-picked bad strings. The
// contract is narrow: Open never panics, never allocates on a length field it
// has not validated, and rejects anything that does not authenticate.

func FuzzOpen(f *testing.F) {
	key, err := hex.DecodeString(DefaultKeyHex)
	if err != nil {
		f.Fatal(err)
	}
	s := &Suite{key: key}
	sealed, err := s.Seal(`{"hello":"world"}`)
	if err != nil {
		f.Fatal(err)
	}

	seeds := []string{
		sealed,
		"",
		"::",
		"::::",
		"AAAA::BBBB::CCCC",
		strings.Repeat("A", 4096) + "::" + strings.Repeat("0", 32) + "::",
		"ABEiM0RVZneImaq7::e01202e62df128e727df29a26580da39::10e2afb691037be6201a754f7b782df6968b1510d229b7e7939d",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, envelope string) {
		plain, err := s.Open(envelope)
		if err != nil {
			return
		}
		// Anything that authenticates has to survive a re-seal: the nonce, tag
		// and ciphertext were all consistent, so the same plaintext must come
		// back out of a fresh envelope.
		again, err := s.Seal(plain)
		if err != nil {
			t.Fatalf("re-seal of an authenticated plaintext failed: %v", err)
		}
		back, err := s.Open(again)
		if err != nil {
			t.Fatalf("re-open of a fresh envelope failed: %v", err)
		}
		if back != plain {
			t.Fatalf("round trip changed the plaintext")
		}
	})
}

func FuzzParseInputs(f *testing.F) {
	for _, raw := range [][]byte{
		[]byte(`{"challenge":{"input":"abc"},"challenge_type":"SHA256","difficulty":8,"memory":128}`),
		[]byte(`{"challenge":{"input":"abc"},"challenge_type":"HashcashScrypt","difficulty":6,"memory":32768}`),
		[]byte(`{"challenge":{"input":"abc"},"challenge_type":"NetworkBandwidth","difficulty":1}`),
		[]byte(`{"challenge":"raw-string","challenge_type":"SHA256","difficulty":4}`),
		[]byte(`{}`),
		[]byte(`null`),
	} {
		f.Add(raw)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		in, input, spec, err := parseInputs(raw)
		if err != nil {
			return
		}
		if in == nil {
			t.Fatal("parsed without error but returned a nil response")
		}
		// An accepted parse can still be useless (no input token, unknown
		// kind): the solver rejects those later. What must never happen is a
		// panic or an endpoint outside the two the flow knows about.
		if input == "" {
			return
		}
		if spec.endpoint != "verify" && spec.endpoint != "mp_verify" {
			t.Fatalf("accepted input with endpoint %q", spec.endpoint)
		}
	})
}

func FuzzParseGoku(f *testing.F) {
	for _, page := range []string{
		`<script>window.gokuProps = {"key":"00","iv":"11","context":"22"};</script>`,
		`<script>window.gokuProps = {"key":"6f{7}1","context":"a\"b"};</script>`,
		`<script>window.gokuProps = {};</script>`,
		`<script>if (window.gokuProps) {}</script>`,
		`window.gokuProps={"a":{"b":1}}`,
	} {
		f.Add([]byte(page))
	}

	f.Fuzz(func(t *testing.T, body []byte) {
		// The contract is simple: no panic, and anything returned must carry
		// the raw bytes the verify payload echoes back.
		g := parseGoku(body)
		if g == nil {
			return
		}
		if len(g.Raw) == 0 {
			t.Fatal("parsed gokuProps without raw bytes")
		}
	})
}

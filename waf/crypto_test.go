package waf

import (
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

// The vector comes from the reference implementation:
//
//	json  = {"hello":"world"}
//	crc32 = D80941D1
//
// If this test fails, the wire format changed and no token will verify.
func TestEncodeChecksumVector(t *testing.T) {
	s := &Suite{key: mustHex(t, DefaultKeyHex)}
	encoded, sum, err := s.Encode(struct {
		Hello string `json:"hello"`
	}{Hello: "world"})
	if err != nil {
		t.Fatal(err)
	}
	if sum != "D80941D1" {
		t.Fatalf("checksum = %s, want D80941D1", sum)
	}
	want := `D80941D1#{"hello":"world"}`
	if encoded != want {
		t.Fatalf("encoded = %q, want %q", encoded, want)
	}
}

// AES-256-GCM with a fixed nonce is deterministic, so the envelope is a
// cross-language vector generated with Node's crypto module. A match proves
// the Go side speaks the same format as challenge.js.
func TestSealMatchesReferenceVector(t *testing.T) {
	s := &Suite{
		key: mustHex(t, DefaultKeyHex),
		iv:  mustHex(t, "00112233445566778899aabb"),
	}
	sealed, err := s.Seal(`D80941D1#{"hello":"world"}`)
	if err != nil {
		t.Fatal(err)
	}
	want := "ABEiM0RVZneImaq7::e01202e62df128e727df29a26580da39::10e2afb691037be6201a754f7b782df6968b1510d229b7e7939d"
	if sealed != want {
		t.Fatalf("sealed =\n%s\nwant\n%s", sealed, want)
	}

	plain, err := s.Open(sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if plain != `D80941D1#{"hello":"world"}` {
		t.Fatalf("open = %q", plain)
	}
}

func TestOpenRejectsTamperedTag(t *testing.T) {
	s := &Suite{key: mustHex(t, DefaultKeyHex), iv: mustHex(t, "00112233445566778899aabb")}
	sealed, err := s.Seal("payload")
	if err != nil {
		t.Fatal(err)
	}
	// Flip one hex digit in the authentication tag.
	bad := []byte(sealed)
	for i := len(bad) - 1; i >= 0; i-- {
		if bad[i] == ':' {
			continue
		}
		switch bad[i] {
		case '0':
			bad[i] = '1'
		default:
			bad[i] = '0'
		}
		break
	}
	if _, err := s.Open(string(bad)); err == nil {
		t.Fatal("tampered envelope opened without error")
	}
}

func TestNewSuiteUsesGokuKey(t *testing.T) {
	altKey := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	g := &GokuProps{Key: altKey, IV: "00112233445566778899aabb"}
	s, warnings := newSuite(g, "auto")
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if got := hex.EncodeToString(s.key); got != altKey {
		t.Fatalf("key = %s, want %s", got, altKey)
	}
	// The default policy must not pin the nonce to the page value.
	if len(s.iv) != 0 {
		t.Fatalf("auto policy kept the goku iv (%d bytes)", len(s.iv))
	}
}

func TestNewSuiteGokuPolicy(t *testing.T) {
	g := &GokuProps{IV: "00112233445566778899aabb"}
	s, warnings := newSuite(g, "goku")
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if hex.EncodeToString(s.iv) != "00112233445566778899aabb" {
		t.Fatalf("iv = %x", s.iv)
	}
}

func TestNewSuiteFallsBackOnBadKey(t *testing.T) {
	s, warnings := newSuite(&GokuProps{Key: "not-a-key", IV: ""}, "auto")
	if len(warnings) != 1 {
		t.Fatalf("warnings = %v", warnings)
	}
	if hex.EncodeToString(s.key) != DefaultKeyHex {
		t.Fatal("did not fall back to the built-in key")
	}
}

func TestNewSuiteIVPolicies(t *testing.T) {
	g := &GokuProps{IV: "00112233445566778899aabb"}

	random, _ := newSuite(g, "random")
	if len(random.iv) != 0 {
		t.Fatal("random policy kept the goku iv")
	}

	goku, _ := newSuite(g, "goku")
	if len(goku.iv) != 12 {
		t.Fatal("goku policy dropped the goku iv")
	}
}

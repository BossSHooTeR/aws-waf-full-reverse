package waf

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	"golang.org/x/crypto/scrypt"
)

// Vectors generated with Node's crypto module:
//
//	sha256('offline-challenge' + '0123ABCD' + n) with 8 leading zero bits -> n=16
//	scrypt(same, salt='0123ABCD', 16, N=2, r=8, p=1) with 8 bits  -> n=155
func TestSHA256Vector(t *testing.T) {
	got, err := solveSHA256(context.Background(), "offline-challenge", "0123ABCD", 8, 1, maxIterations)
	if err != nil {
		t.Fatal(err)
	}
	if got != "16" {
		t.Fatalf("nonce = %s, want 16", got)
	}
}

func TestScryptVector(t *testing.T) {
	got, err := solveScrypt(context.Background(), "offline-challenge", "0123ABCD", 8, 2, 1, maxIterations)
	if err != nil {
		t.Fatal(err)
	}
	if got != "155" {
		t.Fatalf("nonce = %s, want 155", got)
	}
}

func TestSHA256SolutionVerifies(t *testing.T) {
	const (
		input      = "challenge-input"
		sum        = "DEADBEEF"
		difficulty = 10
	)
	nonce, err := solveSHA256(context.Background(), input, sum, difficulty, 4, maxIterations)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte(input + sum + nonce))
	if leadingZeroBits(d[:]) < difficulty {
		t.Fatalf("nonce %s does not meet difficulty %d", nonce, difficulty)
	}
}

func TestScryptSolutionVerifies(t *testing.T) {
	const (
		input      = "challenge-input"
		sum        = "DEADBEEF"
		difficulty = 6
		n          = 2
	)
	nonce, err := solveScrypt(context.Background(), input, sum, difficulty, n, 2, maxIterations)
	if err != nil {
		t.Fatal(err)
	}
	key, err := scrypt.Key([]byte(input+sum+nonce), []byte(sum), n, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		t.Fatal(err)
	}
	if leadingZeroBits(key) < difficulty {
		t.Fatalf("nonce %s does not meet difficulty %d", nonce, difficulty)
	}
}

func TestLeadingZeroBits(t *testing.T) {
	cases := []struct {
		buf  []byte
		want int
	}{
		{[]byte{0xff}, 0},
		{[]byte{0x7f}, 1},
		{[]byte{0x00, 0x0f}, 12},
		{[]byte{0x00, 0x00, 0x01}, 23},
		{[]byte{0x00, 0x00, 0x00}, 24},
	}
	for _, c := range cases {
		if got := leadingZeroBits(c.buf); got != c.want {
			t.Errorf("leadingZeroBits(%x) = %d, want %d", c.buf, got, c.want)
		}
	}
}

func TestLookupChallenge(t *testing.T) {
	cases := []struct {
		in       string
		kind     powKind
		endpoint string
	}{
		{"", powSHA256, "verify"},
		{"SHA256", powSHA256, "verify"},
		{"HashcashScrypt", powScrypt, "verify"},
		{"NetworkBandwidth", powBandwidth, "mp_verify"},
		{"h72f957df656e80ba55f5d8ce2e8c7ccb59687dba3bfb273d54b08a261b2f3002", powScrypt, "verify"},
		{"h7b0c470f0cfe3a80a9e26526ad185f484f6817d0832712a4a37a908786a6a67f", powSHA256, "verify"},
		{"ha9faaffd31b4d5ede2a2e19d2d7fd525f66fee61911511960dcbb52d3c48ce25", powBandwidth, "mp_verify"},
	}
	for _, c := range cases {
		spec, err := lookupChallenge(c.in)
		if err != nil {
			t.Fatalf("%q: %v", c.in, err)
		}
		if spec.kind != c.kind || spec.endpoint != c.endpoint {
			t.Errorf("%q -> %v/%s, want %v/%s", c.in, spec.kind, spec.endpoint, c.kind, c.endpoint)
		}
	}

	if _, err := lookupChallenge("something-new"); !errors.Is(err, ErrUnsupportedPoW) {
		t.Fatalf("unknown algorithm error = %v, want ErrUnsupportedPoW", err)
	}
}

func TestScryptRejectsBadCost(t *testing.T) {
	for _, n := range []int{0, 1, 3, 65536} {
		if _, err := solveScrypt(context.Background(), "i", "s", 1, n, 1, 10); err == nil {
			t.Fatalf("N=%d was accepted", n)
		}
	}
	if _, err := solveScrypt(context.Background(), "i", "s", 129, 2, 1, 10); err == nil {
		t.Fatal("difficulty above 128 bits was accepted")
	}
}

func TestBandwidthSolution(t *testing.T) {
	cases := map[int]int{1: 1024, 2: 10240, 3: 102400, 4: 1048576, 5: 10485760, 99: 1024}
	for diff, want := range cases {
		got, err := base64.StdEncoding.DecodeString(bandwidthSolution(diff))
		if err != nil {
			t.Fatalf("difficulty %d: %v", diff, err)
		}
		if len(got) != want {
			t.Errorf("difficulty %d: %d bytes, want %d", diff, len(got), want)
		}
	}
}

func TestSolveSHA256HonoursCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := solveSHA256(ctx, "x", "y", 64, 2, maxIterations)
	if err == nil {
		t.Fatal("cancelled solve returned a nonce")
	}
}

func TestNonceFormat(t *testing.T) {
	nonce, err := solveSHA256(context.Background(), "a", "b", 1, 1, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strconv.Atoi(nonce); err != nil {
		t.Fatalf("nonce %q is not decimal: %v", nonce, err)
	}
}

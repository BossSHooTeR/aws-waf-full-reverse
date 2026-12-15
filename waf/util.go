package waf

import (
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"math/rand"
	"strings"
	"time"
)

// checksum is the eight character uppercase CRC32 that prefixes every signal
// blob. The verify endpoint recomputes it after AES-GCM decryption; a mismatch
// is rejected before the JSON is even read.
func checksum(data []byte) string {
	return fmt.Sprintf("%08X", crc32.ChecksumIEEE(data))
}

// newRand returns the telemetry source. A zero seed is drawn from crypto/rand
// so two processes never emit the same fingerprint stream.
func newRand(seed int64) *rand.Rand {
	if seed != 0 {
		return rand.New(rand.NewSource(seed))
	}
	var b [8]byte
	if _, err := crand.Read(b[:]); err != nil {
		return rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	var v int64
	for _, x := range b {
		v = v<<8 | int64(x)
	}
	return rand.New(rand.NewSource(v))
}

// isHex reports whether s is an even-length string of hex digits.
func isHex(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// decodeMaterial turns a gokuProps value into bytes. AWS has shipped hex and
// base64 over the years, so both are accepted, hex first. Anything else is
// treated as raw bytes when the length can plausibly be a key or nonce.
func decodeMaterial(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	if isHex(s) {
		if b, err := hex.DecodeString(s); err == nil {
			return b, true
		}
	}
	if b, err := b64Std.DecodeString(s); err == nil && len(b) > 0 {
		return b, true
	}
	if b, err := b64Raw.DecodeString(s); err == nil && len(b) > 0 {
		return b, true
	}
	if b := []byte(s); len(b) >= 8 && len(b) <= 32 {
		return b, true
	}
	return nil, false
}

// validKeyLen reports whether b is a valid AES key size.
func validKeyLen(b []byte) bool {
	return len(b) == 16 || len(b) == 24 || len(b) == 32
}

// newUUID is a v4 UUID for the signal id. Failure to read the entropy source is
// not worth taking the whole solve down for; the fallback still varies.
func newUUID() string {
	var b [16]byte
	if _, err := crand.Read(b[:]); err != nil {
		r := newRand(0)
		for i := range b {
			b[i] = byte(r.Intn(256))
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

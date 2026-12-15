package waf

import (
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var (
	b64Std = base64.StdEncoding
	b64Raw = base64.RawStdEncoding
)

// Suite holds the encryption material of one distribution. AWS challenge.js
// emits the blob as
//
//	base64(iv) :: hex(tag) :: hex(ciphertext)
//
// with AES-GCM over "CRC32#JSON", so the delimiter layout has to match exactly.
type Suite struct {
	key []byte
	iv  []byte // fixed nonce from gokuProps, or nil for a random one per seal
}

// newSuite resolves the key and the nonce policy. Distribution keys win over
// the built-in default. The nonce is random per seal by default, because that is
// what challenge.js does: reusing gokuProps.iv across sessions would make every
// solve from a distribution share one GCM nonce. The goku policy exists only as
// a research escape hatch for a distribution that turns out to care.
func newSuite(g *GokuProps, policy string) (*Suite, []string) {
	key, err := hex.DecodeString(DefaultKeyHex)
	if err != nil {
		// Cannot happen: the constant is compile-time.
		panic("waf: bad default key: " + err.Error())
	}
	s := &Suite{key: key}
	var warnings []string

	if g == nil {
		if policy == "goku" {
			warnings = append(warnings, "iv policy is goku but the page has no gokuProps, using a random nonce")
		}
		return s, warnings
	}
	if g.Key != "" {
		if k, ok := decodeMaterial(g.Key); ok && validKeyLen(k) {
			s.key = k
		} else {
			warnings = append(warnings, "gokuProps.key is not a valid AES key, using the built-in key")
		}
	}
	if policy == "goku" && g.IV != "" {
		if iv, ok := decodeMaterial(g.IV); ok && len(iv) >= 8 && len(iv) <= 16 {
			s.iv = iv
		} else {
			warnings = append(warnings, "gokuProps.iv is not a usable nonce, using a random nonce")
		}
	}
	if policy == "goku" && len(s.iv) == 0 {
		warnings = append(warnings, "iv policy is goku but the page has no usable iv, using a random nonce")
	}
	return s, warnings
}

// Encode turns the signal into the checksum-prefixed plaintext and returns the
// checksum on its own, because the verify body repeats it outside the blob.
func (s *Suite) Encode(v any) (encoded, sum string, err error) {
	body, err := json.Marshal(v)
	if err != nil {
		return "", "", fmt.Errorf("waf: marshal signal: %w", err)
	}
	sum = checksum(body)
	return sum + "#" + string(body), sum, nil
}

// Seal encrypts the encoded signal and renders the three-part envelope.
func (s *Suite) Seal(plaintext string) (string, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", fmt.Errorf("waf: aes: %w", err)
	}

	iv := s.iv
	if len(iv) == 0 {
		iv = make([]byte, 12)
		if _, err := crand.Read(iv); err != nil {
			return "", fmt.Errorf("waf: nonce: %w", err)
		}
	}

	var gcm cipher.AEAD
	if len(iv) == 12 {
		gcm, err = cipher.NewGCM(block)
	} else {
		gcm, err = cipher.NewGCMWithNonceSize(block, len(iv))
	}
	if err != nil {
		return "", fmt.Errorf("waf: gcm: %w", err)
	}

	out := gcm.Seal(nil, iv, []byte(plaintext), nil)
	tagSize := gcm.Overhead()
	ct := out[:len(out)-tagSize]
	tag := out[len(out)-tagSize:]

	var b strings.Builder
	b.WriteString(b64Std.EncodeToString(iv))
	b.WriteString("::")
	b.WriteString(hex.EncodeToString(tag))
	b.WriteString("::")
	b.WriteString(hex.EncodeToString(ct))
	return b.String(), nil
}

// Open reverses Seal. It exists for the test suite and for anyone auditing a
// captured token offline.
func (s *Suite) Open(envelope string) (string, error) {
	parts := strings.Split(envelope, "::")
	if len(parts) != 3 {
		return "", errors.New("waf: envelope must have three parts")
	}
	iv, err := b64Std.DecodeString(parts[0])
	if err != nil {
		return "", fmt.Errorf("waf: envelope iv: %w", err)
	}
	tag, err := hex.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("waf: envelope tag: %w", err)
	}
	ct, err := hex.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("waf: envelope body: %w", err)
	}

	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	var gcm cipher.AEAD
	if len(iv) == 12 {
		gcm, err = cipher.NewGCM(block)
	} else {
		gcm, err = cipher.NewGCMWithNonceSize(block, len(iv))
	}
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, iv, append(ct, tag...), nil)
	if err != nil {
		return "", fmt.Errorf("waf: gcm open: %w", err)
	}
	return string(plain), nil
}

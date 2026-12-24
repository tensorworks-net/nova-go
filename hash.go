package nova

import (
	"encoding/hex"
	"fmt"
	"strings"

	"lukechampine.com/blake3"
)

// Hash is a BLAKE3 digest. It names index IDs, versions and stored objects.
type Hash [32]byte

// Sum returns the hash of data.
func Sum(data []byte) Hash { return blake3.Sum256(data) }

// ParseHash reads 64 hexadecimal digits.
func ParseHash(s string) (Hash, error) {
	var h Hash
	if len(s) != 64 {
		return h, fmt.Errorf("%w: expected 64 hexadecimal digits", ErrInvalid)
	}
	if _, err := hex.Decode(h[:], []byte(s)); err != nil {
		return Hash{}, fmt.Errorf("%w: expected 64 hexadecimal digits", ErrInvalid)
	}
	return h, nil
}

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// IsZero reports whether h is unset.
func (h Hash) IsZero() bool { return h == Hash{} }

// MarshalText implements encoding.TextMarshaler.
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (h *Hash) UnmarshalText(text []byte) (err error) {
	*h, err = ParseHash(string(text))
	return err
}

func derive(context string, parts ...[]byte) (h Hash) {
	blake3.DeriveKey(h[:], context, concat(parts...))
	return
}

func keyed(key Hash, parts ...[]byte) (h Hash) {
	k := blake3.New(32, key[:])
	for _, p := range parts {
		_, _ = k.Write(p)
	}
	k.Sum(h[:0])
	return
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// deceptive reports control characters and those that change the text direction.
func deceptive(r rune) bool {
	return r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x61c || r == 0x200e || r == 0x200f ||
		r >= 0x2028 && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}

func hasDeceptive(s string) bool { return strings.ContainsFunc(s, deceptive) }

package nova

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"io"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

const rangeSize = 1 << 20

func strongPoint(b []byte) bool {
	p, err := new(edwards25519.Point).SetBytes(b)
	return err == nil && new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 0
}

// verifyStrict also rejects keys and nonces of small order, which could make one
// signature valid for several messages.
func verifyStrict(key PublicKey, message, sig []byte) bool {
	return len(sig) == ed25519.SignatureSize && strongPoint(key[:]) && strongPoint(sig[:32]) &&
		ed25519.Verify(key[:], message, sig)
}

// sealer encrypts the records and files of one index. A nil sealer leaves them as they are.
type sealer struct{ records, nonces, files Hash }

func newSealer(key *SecretKey) *sealer {
	if key == nil {
		return nil
	}
	return &sealer{
		records: derive("nova encrypted record v1", key.b[:]),
		nonces:  derive("nova encrypted record nonce v1", key.b[:]),
		files:   derive("nova encrypted file v1", key.b[:]),
	}
}

const recordPad = 256

func (s *sealer) seal(data []byte) []byte {
	if s == nil {
		return data
	}
	padded := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	padded = append(padded, data...)
	padded = append(padded, make([]byte, (recordPad-len(padded)%recordPad)%recordPad)...)
	nonce := keyed(s.nonces, padded)
	aead, _ := chacha20poly1305.NewX(s.records[:])
	return aead.Seal(bytes.Clone(nonce[:24]), nonce[:24], padded, nil)
}

func (s *sealer) open(data []byte) ([]byte, error) {
	if s == nil {
		return data, nil
	}
	bad := fmt.Errorf("%w: an encrypted record does not match the key", ErrInvalid)
	if len(data) < 24 {
		return nil, bad
	}
	aead, _ := chacha20poly1305.NewX(s.records[:])
	plain, err := aead.Open(nil, data[:24], data[24:], nil)
	if err != nil || len(plain) < 4 {
		return nil, bad
	}
	n := uint64(binary.BigEndian.Uint32(plain))
	if uint64(len(plain)) != (n+4+recordPad-1)/recordPad*recordPad || len(bytes.Trim(plain[4+n:], "\x00")) != 0 {
		return nil, bad
	}
	return plain[4 : 4+n], nil
}

// xor encrypts or decrypts bytes from any position of a file.
func (s *sealer) xor(plain Hash, at uint64, data []byte) {
	key := keyed(s.files, plain[:])
	for len(data) > 0 {
		n := min(uint64(len(data)), rangeSize-at%rangeSize)
		var nonce [24]byte
		binary.BigEndian.PutUint64(nonce[:], at/rangeSize)
		c, _ := chacha20.NewUnauthenticatedCipher(key[:], nonce[:])
		within := at % rangeSize
		c.SetCounter(uint32(within / 64))
		if skip := within % 64; skip != 0 {
			var pad [64]byte
			c.XORKeyStream(pad[:skip], pad[:skip])
		}
		c.XORKeyStream(data[:n], data[:n])
		data, at = data[n:], at+n
	}
}

// sealingReader encrypts a file whose hash is already known, and checks that it did not change.
type sealingReader struct {
	s     *sealer
	r     io.Reader
	plain Hash
	at    uint64
	hash  *blake3.Hasher
}

func (r *sealingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	_, _ = r.hash.Write(p[:n])
	r.s.xor(r.plain, r.at, p[:n])
	r.at += uint64(n)
	if err == io.EOF && Hash(r.hash.Sum(nil)) != r.plain {
		return n, fmt.Errorf("the file changed while it was being added")
	}
	return n, err
}

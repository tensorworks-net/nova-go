// Package noise implements the two Noise handshakes that Nova uses:
// NN and NNpsk0 with X25519, ChaCha20-Poly1305 and BLAKE2s.
package noise

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash"
	"math"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// Tag is the length of an authentication tag.
const Tag = chacha20poly1305.Overhead

// ErrDecrypt reports a message that fails authentication.
var ErrDecrypt = errors.New("noise: message authentication failed")

// CipherState encrypts one direction.
type CipherState struct {
	aead  cipher.AEAD
	nonce uint64
}

func (c *CipherState) next() ([]byte, error) {
	if c.nonce == math.MaxUint64 {
		return nil, errors.New("noise: session exhausted")
	}
	var n [12]byte
	binary.LittleEndian.PutUint64(n[4:], c.nonce)
	c.nonce++
	return n[:], nil
}

// Seal appends the encrypted message to out.
func (c *CipherState) Seal(out, ad, plain []byte) ([]byte, error) {
	n, err := c.next()
	if err != nil {
		return nil, err
	}
	return c.aead.Seal(out, n, plain, ad), nil
}

// Open appends the decrypted message to out.
func (c *CipherState) Open(out, ad, sealed []byte) ([]byte, error) {
	n, err := c.next()
	if err != nil {
		return nil, err
	}
	out, err = c.aead.Open(out, n, sealed, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return out, nil
}

// Handshake is the state of one side.
type Handshake struct {
	initiator bool
	psk       bool
	h, ck     [32]byte
	cipher    *CipherState
	local     *ecdh.PrivateKey
	peer      *ecdh.PublicKey
}

func newHash() hash.Hash {
	h, _ := blake2s.New256(nil)
	return h
}

// New starts a handshake. A nil psk selects NN, otherwise it is NNpsk0.
func New(initiator bool, prologue, psk []byte) *Handshake {
	name := "Noise_NN_25519_ChaChaPoly_BLAKE2s"
	if psk != nil {
		name = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s"
	}
	s := &Handshake{initiator: initiator, psk: psk != nil}
	s.h = blake2s.Sum256([]byte(name))
	s.ck = s.h
	s.mixHash(prologue)
	if psk != nil {
		out := s.hkdf(psk, 3)
		s.ck = out[0]
		s.mixHash(out[1][:])
		s.setKey(out[2])
	}
	return s
}

func (s *Handshake) mixHash(data []byte) {
	h := newHash()
	h.Write(s.h[:])
	h.Write(data)
	h.Sum(s.h[:0])
}

func (s *Handshake) hkdf(input []byte, n int) [][32]byte {
	mac := func(key []byte, parts ...[]byte) (out [32]byte) {
		m := hmac.New(newHash, key)
		for _, p := range parts {
			m.Write(p)
		}
		m.Sum(out[:0])
		return
	}
	temp := mac(s.ck[:], input)
	out := make([][32]byte, n)
	var last []byte
	for i := range out {
		out[i] = mac(temp[:], last, []byte{byte(i + 1)})
		last = out[i][:]
	}
	return out
}

func (s *Handshake) setKey(key [32]byte) {
	aead, _ := chacha20poly1305.New(key[:])
	s.cipher = &CipherState{aead: aead}
}

func (s *Handshake) mixKey(input []byte) {
	out := s.hkdf(input, 2)
	s.ck = out[0]
	s.setKey(out[1])
}

func (s *Handshake) token(public []byte) {
	s.mixHash(public)
	if s.psk {
		s.mixKey(public)
	}
}

// Write creates the next message.
func (s *Handshake) Write(payload []byte) ([]byte, error) {
	key := s.local
	if key == nil {
		var err error
		if key, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
			return nil, err
		}
		s.local = key
	}
	out := key.PublicKey().Bytes()
	s.token(out)
	if !s.initiator {
		if err := s.agree(); err != nil {
			return nil, err
		}
	}
	if s.cipher == nil {
		s.mixHash(payload)
		return append(out, payload...), nil
	}
	sealed, err := s.cipher.Seal(nil, s.h[:], payload)
	if err != nil {
		return nil, err
	}
	s.mixHash(sealed)
	return append(out, sealed...), nil
}

var errShort = errors.New("noise: short message")

func (s *Handshake) agree() error {
	secret, err := s.local.ECDH(s.peer)
	if err != nil {
		return err
	}
	s.mixKey(secret)
	return nil
}

// Read processes the next message of the other side and returns its payload.
func (s *Handshake) Read(message []byte) ([]byte, error) {
	if len(message) < 32 {
		return nil, errShort
	}
	peer, err := ecdh.X25519().NewPublicKey(message[:32])
	if err != nil {
		return nil, err
	}
	s.peer = peer
	s.token(message[:32])
	if s.initiator {
		if err := s.agree(); err != nil {
			return nil, err
		}
	}
	body := message[32:]
	if s.cipher == nil {
		s.mixHash(body)
		return body, nil
	}
	plain, err := s.cipher.Open(nil, s.h[:], body)
	if err != nil {
		return nil, err
	}
	s.mixHash(body)
	return plain, nil
}

// Split ends the handshake. id is the same on both sides and unique to the session.
func (s *Handshake) Split() (send, receive *CipherState, id [32]byte) {
	out := s.hkdf(nil, 2)
	make := func(key [32]byte) *CipherState {
		aead, _ := chacha20poly1305.New(key[:])
		return &CipherState{aead: aead}
	}
	first, second := make(out[0]), make(out[1])
	if s.initiator {
		return first, second, s.h
	}
	return second, first, s.h
}

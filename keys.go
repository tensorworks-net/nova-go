package nova

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// PublicKey is an Ed25519 key that signs versions of an index.
type PublicKey [32]byte

// ParsePublicKey reads 64 hexadecimal digits and checks that they are a usable key.
func ParsePublicKey(s string) (PublicKey, error) {
	h, err := ParseHash(s)
	if err != nil || !strongPoint(h[:]) {
		return PublicKey{}, fmt.Errorf("%w: expected an Ed25519 public key of 64 hexadecimal digits", ErrInvalid)
	}
	return PublicKey(h), nil
}

// PublicKeyOf returns the public key of a signer.
func PublicKeyOf(signer crypto.Signer) (PublicKey, error) {
	pub, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return PublicKey{}, fmt.Errorf("%w: signing needs an Ed25519 key, not %T", ErrInvalid, signer.Public())
	}
	return PublicKey(pub), nil
}

func (k PublicKey) String() string { return hex.EncodeToString(k[:]) }

// MarshalText implements encoding.TextMarshaler.
func (k PublicKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (k *PublicKey) UnmarshalText(text []byte) (err error) {
	*k, err = ParsePublicKey(string(text))
	return err
}

func signWith(signer crypto.Signer, message []byte) ([]byte, error) {
	return signer.Sign(rand.Reader, message, crypto.Hash(0))
}

// SecretKey is a shared key of a private index, for peering or for encryption.
// Printing it does not reveal it. Use PeeringText or EncryptionText to share it.
type SecretKey struct{ b Hash }

// NewSecretKey generates a random key.
func NewSecretKey() *SecretKey {
	k := new(SecretKey)
	_, _ = rand.Read(k.b[:])
	return k
}

// ParseSecretKey reads 64 hexadecimal digits, with or without Nova's "nova-peer-" or "nova-read-" prefix.
func ParseSecretKey(s string) (*SecretKey, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "nova-peer-"), "nova-read-")
	h, err := ParseHash(s)
	if err != nil {
		return nil, fmt.Errorf("%w: not a Nova key", ErrInvalid)
	}
	return &SecretKey{h}, nil
}

// String hides the key.
func (k *SecretKey) String() string { return "SecretKey(..)" }

// GoString hides the key.
func (k *SecretKey) GoString() string { return k.String() }

// Format hides the key from every fmt verb.
func (k *SecretKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(k.String())) }

// PeeringText is the form in which Nova shows a peering key. It is a secret.
func (k *SecretKey) PeeringText() string { return "nova-peer-" + k.b.String() }

// EncryptionText is the form in which Nova shows an encryption key. It is a secret.
func (k *SecretKey) EncryptionText() string { return "nova-read-" + k.b.String() }

func (k *SecretKey) mark(kind string) *Hash {
	if k == nil {
		return nil
	}
	m := derive("nova "+kind+" commitment v1", k.b[:])
	return &m
}

// alias hides the IDs of a private index from peers without the key.
func (k *SecretKey) alias(h Hash) Hash {
	if k == nil {
		return h
	}
	return keyed(derive("nova private topic v1", k.b[:]), h[:])
}

// IndexKeys holds the keys of a private index. Both are optional and independent.
type IndexKeys struct {
	// Peering restricts who can exchange the data.
	Peering *SecretKey
	// Encryption restricts who can read names, fields and contents.
	Encryption *SecretKey
}

func (k IndexKeys) check(v *Version) error {
	if !sameHash(k.Peering.mark("peering"), v.Peering) {
		return fmt.Errorf("%w: the peering key does not match this index", ErrNoKey)
	}
	if v.Encryption == nil && k.Encryption != nil || k.Encryption != nil && !sameHash(k.Encryption.mark("encryption"), v.Encryption) {
		return fmt.Errorf("%w: the encryption key does not match this index", ErrNoKey)
	}
	return nil
}

func sameHash(a, b *Hash) bool { return a == b || a != nil && b != nil && *a == *b }

// Invite is what a reader needs to open an index. With keys it is a secret.
type Invite struct {
	// ID is an index ID or the hash of one of its versions.
	ID   Hash
	Keys IndexKeys
}

const invitePrefix = "nova-invite-"

func inviteSum(body string) string {
	sum := derive("nova invite checksum v1", []byte(body))
	return hex.EncodeToString(sum[:4])
}

// Text returns the invite as Nova shares it, or a plain ID without keys.
func (i Invite) Text() string {
	body := i.ID.String()
	if i.Keys.Peering == nil && i.Keys.Encryption == nil {
		return body
	}
	if i.Keys.Peering != nil {
		body += "-p" + i.Keys.Peering.b.String()
	}
	if i.Keys.Encryption != nil {
		body += "-e" + i.Keys.Encryption.b.String()
	}
	return invitePrefix + body + "-" + inviteSum(body)
}

// String hides the keys. Use Text to share an invite.
func (i Invite) String() string { return "Invite(" + i.ID.String() + ")" }

// ParseInvite reads an invite.
func ParseInvite(s string) (Invite, error) {
	damaged := fmt.Errorf("%w: this invite is incomplete or damaged", ErrInvalid)
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), invitePrefix)
	cut := strings.LastIndexByte(rest, '-')
	if !ok || cut < 0 || inviteSum(rest[:cut]) != rest[cut+1:] {
		return Invite{}, damaged
	}
	parts := strings.Split(rest[:cut], "-")
	id, err := ParseHash(parts[0])
	if err != nil {
		return Invite{}, damaged
	}
	out := Invite{ID: id}
	for _, p := range parts[1:] {
		if len(p) != 65 {
			return Invite{}, damaged
		}
		h, err := ParseHash(p[1:])
		slot := map[byte]**SecretKey{'p': &out.Keys.Peering, 'e': &out.Keys.Encryption}[p[0]]
		if err != nil || slot == nil || *slot != nil {
			return Invite{}, damaged
		}
		*slot = &SecretKey{h}
	}
	return out, nil
}

type keyFile struct {
	Version   int        `json:"version"`
	Name      string     `json:"name"`
	Algorithm string     `json:"algorithm"`
	PublicKey string     `json:"public_key"`
	SecretKey string     `json:"secret_key"`
	Cipher    string     `json:"cipher,omitempty"`
	Nonce     string     `json:"nonce,omitempty"`
	KDF       string     `json:"kdf,omitempty"`
	KDFParams *kdfParams `json:"kdf_params,omitempty"`
}

type kdfParams struct {
	Salt  string `json:"salt"`
	MCost uint32 `json:"m_cost"`
	TCost uint32 `json:"t_cost"`
	PCost uint32 `json:"p_cost"`
}

// The defaults of Nova: 19 MiB, two passes, one lane.
var defaultKDF = kdfParams{MCost: 19456, TCost: 2, PCost: 1}

// EncodeKey writes a signing key as a Nova key file. Without a passphrase the
// secret key is stored as it is.
func EncodeKey(name string, key ed25519.PrivateKey, passphrase string) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: expected an Ed25519 private key", ErrInvalid)
	}
	ok := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == ' ' || r == '-' || r == '_'
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 || strings.ContainsFunc(name, func(r rune) bool { return !ok(r) }) {
		return nil, fmt.Errorf("%w: key names have 1 to 40 letters, digits, spaces, '-' and '_'", ErrInvalid)
	}
	f := keyFile{
		Version: 1, Name: name, Algorithm: "ed25519",
		PublicKey: hex.EncodeToString(key[32:]), SecretKey: hex.EncodeToString(key.Seed()),
	}
	if passphrase != "" {
		salt, nonce := make([]byte, 16), make([]byte, chacha20poly1305.NonceSizeX)
		_, _ = rand.Read(salt)
		_, _ = rand.Read(nonce)
		params := defaultKDF
		params.Salt = hex.EncodeToString(salt)
		aead, _ := chacha20poly1305.NewX(argon2.IDKey([]byte(passphrase), salt, params.TCost, params.MCost, uint8(params.PCost), 32))
		f.SecretKey = hex.EncodeToString(aead.Seal(nil, nonce, key.Seed(), nil))
		f.Cipher, f.Nonce, f.KDF, f.KDFParams = "xchacha20poly1305", hex.EncodeToString(nonce), "argon2id", &params
	}
	return json.MarshalIndent(f, "", "  ")
}

// DecodeKey reads a Nova key file. Keys that Nova locked with the system
// keystore, Windows Hello or Touch ID cannot be read outside of Nova: give such
// a key a passphrase first, or export it.
func DecodeKey(data []byte, passphrase string) (ed25519.PrivateKey, error) {
	var f keyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%w: not a key file: %v", ErrInvalid, err)
	}
	if f.Version != 1 || f.Algorithm != "ed25519" {
		return nil, fmt.Errorf("%w: unsupported key file", ErrInvalid)
	}
	secret, err := hex.DecodeString(f.SecretKey)
	if err != nil {
		return nil, fmt.Errorf("%w: damaged key file", ErrInvalid)
	}
	switch {
	case f.Cipher == "":
	case f.KDF == "argon2id" && f.Cipher == "xchacha20poly1305" && f.KDFParams != nil:
		p := f.KDFParams
		// The file chooses these, so limit what opening it can cost.
		if p.MCost > 1<<20 || p.TCost < 1 || p.TCost > 16 || p.PCost < 1 || p.PCost > 16 || p.MCost < 8*p.PCost {
			return nil, fmt.Errorf("%w: the passphrase settings of this key file are not supported", ErrInvalid)
		}
		salt, err1 := hex.DecodeString(p.Salt)
		nonce, err2 := hex.DecodeString(f.Nonce)
		if err1 != nil || err2 != nil || len(nonce) != chacha20poly1305.NonceSizeX {
			return nil, fmt.Errorf("%w: damaged key file", ErrInvalid)
		}
		if passphrase == "" {
			return nil, fmt.Errorf("%w: this signing key needs a passphrase", ErrNoKey)
		}
		aead, _ := chacha20poly1305.NewX(argon2.IDKey([]byte(passphrase), salt, p.TCost, p.MCost, uint8(p.PCost), 32))
		if secret, err = aead.Open(nil, nonce, secret, nil); err != nil {
			return nil, fmt.Errorf("%w: wrong passphrase", ErrNoKey)
		}
	default:
		return nil, fmt.Errorf("%w: this key is locked by %q, which only Nova can open", ErrNoKey, f.KDF)
	}
	if len(secret) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: damaged key file", ErrInvalid)
	}
	key := ed25519.NewKeyFromSeed(secret)
	if hex.EncodeToString(key[32:]) != f.PublicKey {
		return nil, fmt.Errorf("%w: the public key does not match the secret key", ErrInvalid)
	}
	return key, nil
}

// SaveKey writes a signing key to a new file that only the user can read. It
// never replaces a file.
func SaveKey(path string, key ed25519.PrivateKey, passphrase string) error {
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	data, err := EncodeKey(name, key, passphrase)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// LoadKey reads a signing key from a file.
func LoadKey(path, passphrase string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeKey(data, passphrase)
}

func sortKeys(keys []PublicKey) []PublicKey {
	out := append([]PublicKey{}, keys...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && bytes.Compare(out[j][:], out[j-1][:]) < 0; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

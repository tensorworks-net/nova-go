package nova

import (
	"context"
	"crypto"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/tensorworks-net/nova-go/internal/cbor"
)

const (
	typeVersion  = 2
	typeFile     = 4
	maxSequence  = 100_000
	maxEntries   = 1_000_000_000_000
	maxNameRunes = 60
)

// Version is one signed state of an index.
type Version struct {
	Name      string
	Directory Hash
	Count     uint64
	Sequence  uint64
	// Previous is nil for the first version.
	Previous *Hash
	// Peering and Encryption commit to the keys of a private index.
	Peering, Encryption *Hash
	// Signer founded the index. Versions with a policy can be signed by others: see Signers.
	Signer PublicKey

	indexID   *Hash
	sig       []byte
	authority *authority
	hash      Hash
}

// ID is the hash of this version.
func (v *Version) ID() Hash { return v.hash }

// IndexID is the permanent ID of the index, which is the hash of its first version.
func (v *Version) IndexID() Hash {
	if v.indexID == nil {
		return v.hash
	}
	return *v.indexID
}

// HasPolicy reports whether the version carries publishing permissions. Without
// them only Signer can publish.
func (v *Version) HasPolicy() bool { return v.authority != nil }

// Policy returns who can sign the next version.
func (v *Version) Policy() Policy {
	if v.authority == nil {
		return SingleKey(v.Signer)
	}
	return v.authority.policy.sorted()
}

// Signers returns the keys that signed this version.
func (v *Version) Signers() []PublicKey {
	if v.authority == nil {
		return []PublicKey{v.Signer}
	}
	return slices.Clone(v.authority.signers)
}

func optional(h *Hash) any {
	if h == nil {
		return nil
	}
	return h[:]
}

func (v *Version) encode() ([]byte, error) {
	m := map[string]any{
		"kind": "index", "name": v.Name, "directory": v.Directory[:], "count": v.Count, "seq": v.Sequence,
		"index_id": optional(v.indexID), "prev": optional(v.Previous), "peering": optional(v.Peering),
		"encryption": optional(v.Encryption), "signer": v.Signer[:], "sig": append([]byte{}, v.sig...),
	}
	if v.authority != nil {
		m["authority"] = v.authority.value()
	}
	data, err := cbor.Marshal(m)
	return append([]byte{typeVersion}, data...), err
}

// ParseVersion decodes one version and verifies its signatures. It does not
// check the versions before it.
func ParseVersion(data []byte) (*Version, error) {
	if len(data) == 0 || data[0] != typeVersion {
		return nil, fmt.Errorf("%w: not an index version", ErrInvalid)
	}
	value, err := cbor.Unmarshal(data[1:])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	r := newRecord("version", value)
	kind := r.text("kind")
	v := &Version{
		Name: r.text("name"), Directory: r.hash("directory"), Count: r.uint("count"), Sequence: r.uint("seq"),
		indexID: r.nullable("index_id"), Previous: r.nullable("prev"), Peering: r.nullable("peering"),
		Encryption: r.nullable("encryption"), Signer: PublicKey(r.hash("signer")), sig: r.bytes("sig"), hash: Sum(data),
	}
	if r.has("authority") {
		if v.authority, err = decodeAuthority(r.any("authority")); err != nil {
			return nil, err
		}
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	if kind != "index" {
		return nil, fmt.Errorf("%w: not an index version", ErrInvalid)
	}
	return v, v.verify(data)
}

func validName(name string) error {
	if name == "" || strings.TrimSpace(name) != name || !utf8.ValidString(name) || hasDeceptive(name) ||
		utf8.RuneCountInString(name) > maxNameRunes {
		return fmt.Errorf("%w: index names have 1 to %d characters, without control characters or outer spaces", ErrInvalid, maxNameRunes)
	}
	return nil
}

func (v *Version) message() []byte {
	or := func(h *Hash) []byte {
		if h == nil {
			return make([]byte, 32)
		}
		return h[:]
	}
	mark := func(h *Hash) []byte {
		if h == nil {
			return make([]byte, 33)
		}
		return append([]byte{1}, h[:]...)
	}
	out := binary.LittleEndian.AppendUint32([]byte("nova-index-v3"), uint32(len(v.Name)))
	out = append(append(out, v.Name...), v.Directory[:]...)
	out = binary.LittleEndian.AppendUint64(out, v.Count)
	out = binary.LittleEndian.AppendUint64(out, v.Sequence)
	return append(out, concat(or(v.indexID), or(v.Previous), mark(v.Peering), mark(v.Encryption))...)
}

func (v *Version) verify(encoded []byte) error {
	if err := validName(v.Name); err != nil {
		return err
	}
	if v.Count > maxEntries || v.Sequence > maxSequence {
		return fmt.Errorf("%w: version exceeds the limits", ErrInvalid)
	}
	first := v.Sequence == 0
	if first != (v.Previous == nil) || first != (v.indexID == nil) {
		return fmt.Errorf("%w: version does not fit its sequence number", ErrInvalid)
	}
	if v.authority != nil {
		return v.verifyApprovals(encoded)
	}
	if !verifyStrict(v.Signer, v.message(), v.sig) {
		return fmt.Errorf("%w: bad signature", ErrInvalid)
	}
	return nil
}

// follows checks that v is a valid successor of parent.
func (v *Version) follows(parent *Version) error {
	switch {
	case v.Previous == nil || *v.Previous != parent.hash || parent.Sequence+1 != v.Sequence:
		return fmt.Errorf("%w: versions are not consecutive", ErrInvalid)
	case parent.IndexID() != v.IndexID() || parent.Signer != v.Signer:
		return fmt.Errorf("%w: versions belong to different indexes", ErrInvalid)
	case !sameHash(parent.Peering, v.Peering) || !sameHash(parent.Encryption, v.Encryption):
		return fmt.Errorf("%w: the keys of an index cannot change", ErrInvalid)
	}
	return v.authorizedBy(parent)
}

// verifyChain checks every version back to the first. visit, if set, sees each of them, newest first.
func verifyChain(ctx context.Context, head *Version, src source, visit func(*Version) error) error {
	for v := head; ; {
		if visit != nil {
			if err := visit(v); err != nil {
				return err
			}
		}
		if v.Previous == nil {
			if v.hash != head.IndexID() {
				return fmt.Errorf("%w: the history does not start at the index ID", ErrInvalid)
			}
			return nil
		}
		data, err := src.object(ctx, *v.Previous)
		if err != nil {
			return fmt.Errorf("version %d: %w", v.Sequence-1, err)
		}
		parent, err := ParseVersion(data)
		if err != nil {
			return fmt.Errorf("version %d: %w", v.Sequence-1, err)
		}
		if err := v.follows(parent); err != nil {
			return fmt.Errorf("version %d: %w", v.Sequence, err)
		}
		v = parent
	}
}

// successor starts the version after v.
func (v *Version) successor(name string, directory Hash, count uint64) (*Version, error) {
	if v.Sequence >= maxSequence {
		return nil, fmt.Errorf("%w: the index has reached its last version", ErrInvalid)
	}
	id, prev := v.IndexID(), v.hash
	return &Version{
		Name: name, Directory: directory, Count: count, Sequence: v.Sequence + 1, Previous: &prev,
		Peering: v.Peering, Encryption: v.Encryption, Signer: v.Signer, indexID: &id,
	}, nil
}

// sign completes a version: with one key as before, or by policy.
func (v *Version) sign(policy *Policy, nextID uint64, signers []crypto.Signer) ([]byte, *Version, error) {
	if len(signers) == 0 {
		return nil, nil, fmt.Errorf("%w: no signing key given", ErrPermission)
	}
	if policy != nil {
		if nextID > math.MaxInt64 {
			return nil, nil, fmt.Errorf("%w: no entry IDs left", ErrInvalid)
		}
		if err := v.approve(*policy, nextID, signers); err != nil {
			return nil, nil, err
		}
	} else {
		if len(signers) != 1 {
			return nil, nil, fmt.Errorf("%w: several signing keys need a publishing policy", ErrPermission)
		}
		key, err := PublicKeyOf(signers[0])
		if err != nil {
			return nil, nil, err
		}
		if v.Sequence == 0 {
			v.Signer = key
		} else if v.Signer != key {
			return nil, nil, fmt.Errorf("%w: only the key that founded this index can publish it", ErrPermission)
		}
		if v.sig, err = signWith(signers[0], v.message()); err != nil {
			return nil, nil, err
		}
	}
	data, err := v.encode()
	if err != nil {
		return nil, nil, err
	}
	// Signers can be remote. Check what they returned before it becomes public.
	done, err := ParseVersion(data)
	return data, done, err
}

package nova

import (
	"bytes"
	"crypto"
	"fmt"
	"slices"

	"github.com/tensorworks-net/nova-go/internal/cbor"
)

// Limits of a publishing policy.
const (
	maxRoleKeys = 64
	maxSigners  = 128
)

// Quorum is a set of keys and how many of them have to sign.
type Quorum struct {
	Keys     []PublicKey `json:"keys"`
	Required int         `json:"required"`
}

// KeysOf returns a quorum in which required of the keys must sign.
func KeysOf(required int, keys ...PublicKey) Quorum {
	return Quorum{Keys: sortKeys(keys), Required: required}
}

// Policy says who can sign the next version of an index.
type Policy struct {
	// Publish signs new content.
	Publish Quorum `json:"publish"`
	// Mint can add publishing keys. It may be empty, and then only Root can.
	Mint Quorum `json:"mint"`
	// Revoke can remove publishing keys. It may be empty, and then only Root can.
	Revoke Quorum `json:"revoke"`
	// Root can change everything, including the other roles.
	Root Quorum `json:"root"`
}

// SingleKey is the policy of an index that one key controls.
func SingleKey(key PublicKey) Policy {
	q := func() Quorum { return KeysOf(1, key) }
	return Policy{Publish: q(), Mint: q(), Revoke: q(), Root: q()}
}

// Equal reports whether both policies grant the same permissions.
func (p Policy) Equal(o Policy) bool {
	return p.Publish.equal(o.Publish) && p.Mint.equal(o.Mint) && p.Revoke.equal(o.Revoke) && p.Root.equal(o.Root)
}

func (q Quorum) equal(o Quorum) bool { return q.Required == o.Required && slices.Equal(q.Keys, o.Keys) }

func (q Quorum) met(signers []PublicKey) bool {
	n := 0
	for _, k := range q.Keys {
		if slices.Contains(signers, k) {
			n++
		}
	}
	return n >= q.Required
}

func ascending(keys []PublicKey) bool {
	for i := 1; i < len(keys); i++ {
		if bytes.Compare(keys[i-1][:], keys[i][:]) >= 0 {
			return false
		}
	}
	return true
}

// Validate checks the keys and thresholds. Keys must be sorted, which KeysOf does.
func (p Policy) Validate() error {
	for _, role := range []struct {
		name     string
		q        Quorum
		optional bool
	}{{"publish", p.Publish, false}, {"mint", p.Mint, true}, {"revoke", p.Revoke, true}, {"root", p.Root, false}} {
		n := len(role.q.Keys)
		if n > maxRoleKeys || !ascending(role.q.Keys) {
			return fmt.Errorf("%w: %s needs up to %d distinct, sorted keys", ErrInvalid, role.name, maxRoleKeys)
		}
		if !(role.optional && n == 0 && role.q.Required == 1) && (role.q.Required < 1 || role.q.Required > n) {
			return fmt.Errorf("%w: %s cannot require %d of %d keys", ErrInvalid, role.name, role.q.Required, n)
		}
		for _, k := range role.q.Keys {
			if !strongPoint(k[:]) {
				return fmt.Errorf("%w: %s has an unusable key", ErrInvalid, role.name)
			}
		}
	}
	return nil
}

func (p Policy) sorted() Policy {
	for _, q := range []*Quorum{&p.Publish, &p.Mint, &p.Revoke, &p.Root} {
		q.Keys = sortKeys(q.Keys)
	}
	return p
}

func (p Policy) permitsChange(next Policy, signers []PublicKey) bool {
	if p.Root.met(signers) {
		return true
	}
	missing := func(from, in []PublicKey) bool {
		return slices.ContainsFunc(from, func(k PublicKey) bool { return !slices.Contains(in, k) })
	}
	adds, removes := missing(next.Publish.Keys, p.Publish.Keys), missing(p.Publish.Keys, next.Publish.Keys)
	return p.Root.equal(next.Root) && p.Mint.equal(next.Mint) && p.Revoke.equal(next.Revoke) &&
		p.Publish.Required == next.Publish.Required &&
		(!adds || p.Mint.met(signers)) && (!removes || p.Revoke.met(signers))
}

// authority is the part of a version that carries its policy and approvals.
type authority struct {
	policy     Policy
	nextID     uint64
	signers    []PublicKey
	signatures [][]byte
}

func (q Quorum) value() map[string]any {
	return map[string]any{"keys": keyTexts(q.Keys), "required": q.Required}
}

func keyTexts(keys []PublicKey) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k.String()
	}
	return out
}

func (a *authority) value() map[string]any {
	signatures := make([]any, len(a.signatures))
	for i, s := range a.signatures {
		signatures[i] = s
	}
	return map[string]any{
		"policy": map[string]any{
			"publish": a.policy.Publish.value(), "mint": a.policy.Mint.value(),
			"revoke": a.policy.Revoke.value(), "root": a.policy.Root.value(),
		},
		"next_id": a.nextID, "signers": keyTexts(a.signers), "signatures": signatures,
	}
}

func decodeKeys(r *record, name string) []PublicKey {
	var keys []PublicKey
	for _, item := range r.list(name) {
		s, _ := item.(string)
		h, err := ParseHash(s)
		if err != nil || h.String() != s {
			r.fail(name)
			return nil
		}
		keys = append(keys, PublicKey(h))
	}
	return keys
}

func decodeAuthority(v any) (*authority, error) {
	r := newRecord("authority", v)
	a := &authority{nextID: r.uint("next_id"), signers: decodeKeys(r, "signers")}
	for _, item := range r.list("signatures") {
		sig, ok := item.([]byte)
		if !ok {
			r.fail("signatures")
		}
		a.signatures = append(a.signatures, sig)
	}
	p := newRecord("policy", r.any("policy"))
	for name, q := range map[string]*Quorum{"publish": &a.policy.Publish, "mint": &a.policy.Mint, "revoke": &a.policy.Revoke, "root": &a.policy.Root} {
		role := newRecord(name, p.any(name))
		q.Keys = decodeKeys(role, "keys")
		n := role.uint("required")
		if n > maxRoleKeys {
			role.fail("required")
		}
		q.Required = int(n)
		if err := role.done(); err != nil {
			return nil, err
		}
	}
	if err := p.done(); err != nil {
		return nil, err
	}
	return a, r.done()
}

// approvalMessage is what every signer of a version with a policy signs.
func (v *Version) approvalMessage() ([]byte, error) {
	blank, a := *v, *v.authority
	a.signatures = nil
	blank.authority = &a
	data, err := blank.encode()
	return append([]byte("nova-index-v4"), data...), err
}

func (v *Version) verifyApprovals(encoded []byte) error {
	a := v.authority
	if err := a.policy.Validate(); err != nil {
		return err
	}
	if a.nextID < 1 || len(v.sig) != 0 || len(a.signers) == 0 || len(a.signers) > maxSigners || !ascending(a.signers) ||
		len(a.signers) != len(a.signatures) || len(encoded) > cbor.MaxObject {
		return fmt.Errorf("%w: bad list of signatures", ErrInvalid)
	}
	if v.Sequence == 0 && (!slices.Contains(a.policy.Root.Keys, v.Signer) || !slices.Contains(a.signers, v.Signer) ||
		!a.policy.Root.met(a.signers) || !a.policy.Publish.met(a.signers)) {
		return fmt.Errorf("%w: the first version needs the approval of its root and publishing keys, including the founding root key", ErrPermission)
	}
	message, err := v.approvalMessage()
	if err != nil {
		return err
	}
	for i, key := range a.signers {
		if !verifyStrict(key, message, a.signatures[i]) {
			return fmt.Errorf("%w: bad approval signature", ErrInvalid)
		}
	}
	return nil
}

// authorizedBy checks a version against the policy of the one before it.
func (v *Version) authorizedBy(parent *Version) error {
	a, prior := v.authority, parent.authority
	if a == nil {
		if prior != nil {
			return fmt.Errorf("%w: a version cannot drop its publishing policy", ErrPermission)
		}
		return nil
	}
	old := parent.Policy()
	same := old.Equal(a.policy)
	if prior != nil && (a.nextID < prior.nextID || !same && a.nextID != prior.nextID) {
		return fmt.Errorf("%w: bad entry ID counter", ErrInvalid)
	}
	if same {
		if !old.Publish.met(a.signers) {
			return fmt.Errorf("%w: publishing needs %d authorized signature(s)", ErrPermission, old.Publish.Required)
		}
		return nil
	}
	if v.Name != parent.Name || v.Directory != parent.Directory || v.Count != parent.Count {
		return fmt.Errorf("%w: a policy change cannot publish content", ErrPermission)
	}
	if !old.permitsChange(a.policy, a.signers) {
		return fmt.Errorf("%w: adding publishers needs mint approval, removing them revoke approval, and any other change root approval", ErrPermission)
	}
	return nil
}

// approve signs a version that carries a policy. For the first version the
// founding key is the first root key among the signers.
func (v *Version) approve(policy Policy, nextID uint64, signers []crypto.Signer) error {
	byKey := map[PublicKey]crypto.Signer{}
	var keys []PublicKey
	for _, s := range signers {
		k, err := PublicKeyOf(s)
		if err != nil {
			return err
		}
		byKey[k] = s
		keys = append(keys, k)
	}
	keys = sortKeys(keys)
	if !ascending(keys) {
		return fmt.Errorf("%w: use each signing key once", ErrInvalid)
	}
	if v.Sequence == 0 {
		i := slices.IndexFunc(keys, func(k PublicKey) bool { return slices.Contains(policy.Root.Keys, k) })
		if i < 0 {
			return fmt.Errorf("%w: the first version needs a root key", ErrPermission)
		}
		v.Signer = keys[i]
	}
	v.sig = nil
	v.authority = &authority{policy: policy, nextID: nextID, signers: keys}
	message, err := v.approvalMessage()
	if err != nil {
		return err
	}
	for _, k := range keys {
		sig, err := signWith(byKey[k], message)
		if err != nil {
			return err
		}
		v.authority.signatures = append(v.authority.signatures, sig)
	}
	return nil
}

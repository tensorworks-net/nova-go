# Publishing keys and roles

An index normally has one key, and only that key can publish. With a policy, several keys can. The index ID stays the same.

**Versions of Nova without shared publishing cannot read an index with a policy**, and there is no way back to one key without
a policy. Everybody who reads the index has to update first.

| Role | What it allows |
| --- | --- |
| `Publish` | Publish files, folders, names and metadata |
| `Mint` | Add keys to `Publish` |
| `Revoke` | Remove keys from `Publish` |
| `Root` | Change every role and every number of signatures |

A role is a `Quorum`: up to 64 keys, and how many of them have to sign. `KeysOf(2, a, b, c)` needs two of three. `Mint` and
`Revoke` can be empty, `KeysOf(1)`. Then only `Root` can do it.

## Start with a policy

```go
policy := nova.Policy{
	Publish: nova.KeysOf(1, owner, writer),
	Mint:    nova.KeysOf(1, issuer),
	Revoke:  nova.KeysOf(1, remover),
	Root:    nova.KeysOf(1, owner),
}
index, err := draft.PublishFirst(ctx, policy, ownerKey)
```

The signers must meet both `Root` and `Publish`.

## Change it

```go
policy := index.Policy()
policy.Publish = nova.KeysOf(1, owner, writer, newWriter)
index, err = draft.ChangePolicy(ctx, index.ID(), policy, issuerKey)
```

This also works for an index that has one key and no policy yet. Its key has all roles until then. A change publishes a version
that has the same contents, and leaves unpublished edits in the draft. The version that you pass is the one whose policy you
looked at. If it is no longer the current one, you get `ErrConflict` and can look again.

With more than one signature, pass all signers at once: `draft.Publish(ctx, alice, bob)`. Nova does not collect signatures over
the network. A signer can be your own `crypto.Signer` that asks another machine.

## Good to know

- Removing a key affects later versions. What it signed before stays valid.
- A key can have several roles. Remove a stolen key from all of them.
- `Mint` can add any key, also one that its holder controls. `Root` can do everything.
- If you lose so many root keys that the rest cannot meet `Root`, nobody can repair the roles.
- `index.Signer` is the key that founded the index, and readers check it with `TrustedSigner`. `index.Signers()` lists who
  signed this version.
- Everyone who stores the index can see its keys and roles, also if the contents are encrypted.
- Roles have nothing to do with peering and encryption keys, which control who can fetch and read.

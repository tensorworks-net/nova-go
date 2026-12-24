# Private indexes

Two independent keys make an index private.

- The **peering key** decides who can exchange it. Other peers don't even learn that you have it.
- The **encryption key** decides who can read names, metadata and files. Peers without it can still store the data for you.

```go
keys := nova.IndexKeys{Peering: nova.NewSecretKey(), Encryption: nova.NewSecretKey()}
draft, err := nova.NewDraft(store, "Family photos", &nova.DraftOptions{Keys: keys})
// ... add files and publish
server, err := nova.Serve(ctx, []nova.Share{{Store: store, Peering: keys.Peering}}, nil)
invite := index.Invite().Text()
```

A reader opens the invite like an index ID: `client.Open(ctx, invite, nil)`.

**An invite is a secret.** It contains the keys. Printing an `Invite` or a `SecretKey` with `fmt` hides them, and only `Text`,
`PeeringText` and `EncryptionText` show them. To let someone store the index without reading it, remove the encryption key:

```go
invite := index.Invite()
invite.Keys.Encryption = nil
```

Keep a backup of the keys. Without the encryption key nobody can read the index again. The keys cannot be changed: to shut
someone out, make a new index. What they have already stays with them.

The index's name, sizes, times, entry count, signing keys and roles are not encrypted. Equal files in one index look equal to
those who store them. Data in the store on your disk is encrypted if the index is, but not if it only has a peering key.

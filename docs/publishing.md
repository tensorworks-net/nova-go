# Publish and edit

## Stores

A store keeps published data. `OpenDir` keeps it in a folder and `MemoryStore` in memory. You can implement `Store` for
others, such as a database or S3.

A server shares everything in a store. Use one store for public indexes and another for each peering key. `Publish` and `Serve`
return an error if they are mixed. Only one process at a time may publish to a `DirStore`.

## Signing keys

```go
_, key, err := ed25519.GenerateKey(rand.Reader)
err = nova.SaveKey("key.json", key, "a passphrase")
key, err = nova.LoadKey("key.json", "a passphrase")
```

These are the key files of Nova itself. Keep a backup: nobody can publish a new version of the index without its key. `Publish`
takes any `crypto.Signer` with an Ed25519 key, so the key can stay in a hardware module.

## A new index

```go
draft, err := nova.NewDraft(store, "Songs", &nova.DraftOptions{
	Config: nova.Config{Schema: map[string]nova.FieldType{"year": nova.Integer, "genre": nova.Keyword}},
})
song, err := draft.AddFile(ctx, "song.flac", map[string]any{"year": 1984, "genre": "synth"})
album, err := draft.AddFolder(ctx, "Album", os.DirFS("album"), nil)
index, err := draft.Publish(ctx, key)
```

The schema is optional. It applies to fields that it names, and others can hold anything that JSON can. `Add` takes an
`io.Reader`, and `AddIndex` lists another public index. Files are copied to the store when you add them. Nobody sees the
changes before `Publish`.

## A new version

```go
index, err := nova.OpenStored(ctx, store, id, nova.IndexKeys{})
draft, err := index.Edit(ctx, store)
err = draft.Update(ctx, song.ID, "Song.flac", map[string]any{"year": 1985})
err = draft.Remove(album.ID)
index, err = draft.Publish(ctx, key)
```

Old versions stay readable for everyone who has them, and removed entries stay in them. **You cannot take back what you
published.** IDs of removed entries are not used again.

You can also edit an index that you opened from peers, for example on a second computer. `Edit` copies the records and the
history to your store, but no files. Your server then shares only what is in your store, so keep a peer online that has the
files, or download and add them again.

If someone else published to the store in the meantime, `Publish` returns `ErrConflict`. Start a new draft from the newest
version then. Two computers that publish at the same time without seeing each other create two histories. Readers refuse such
an index with `ErrConflict` until one of the histories is gone, so agree on who publishes.

Entries with an outside source, such as torrents, can only be published by Nova itself. `Publish` refuses to change an index
that has any.

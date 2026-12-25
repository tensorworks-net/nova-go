# Nova for Go

[![Go Reference](https://pkg.go.dev/badge/github.com/tensorworks-net/nova-go.svg)](https://pkg.go.dev/github.com/tensorworks-net/nova-go)

Read, publish and serve [Nova](https://github.com/tensorworks-net/nova) indexes from your own program. An index is a
signed catalog of files that peers share with each other. This is a library in plain Go. It needs no cgo and no installed
Nova.

```sh
go get github.com/tensorworks-net/nova-go
```

It needs Go 1.26 or later. The API can still change before 1.0.

## Read an index

```go
client, err := nova.NewClient(ctx, nova.ClientOptions{Seeds: []string{"192.0.2.1:47480"}})
if err != nil {
	return err
}
defer client.Close()

index, err := client.Open(ctx, "INDEX_ID", nil)
if err != nil {
	return err
}
for entry, err := range index.Search(ctx, "rain oslo") {
	if err != nil {
		return err
	}
	if _, err := index.Download(ctx, entry, "downloads"); err != nil {
		return err
	}
}
```

Signatures, history and every byte of the files are checked before you get them, so you don't have to trust the peers.

## Publish an index

```go
store, err := nova.OpenDir("nova-data")
// ...
draft, err := nova.NewDraft(store, "Field recordings", nil)
// ...
_, err = draft.AddFile(ctx, "rain.flac", map[string]any{"place": "Oslo"})
// ...
index, err := draft.Publish(ctx, key) // an ed25519.PrivateKey or any other crypto.Signer
// ...
server, err := nova.Serve(ctx, []nova.Share{{Store: store}}, &nova.ServerOptions{UDPAddr: ":47480"})
```

The [examples](examples) are complete programs. Try them on one computer:

```sh
go run ./examples/publish -name "My files" README.md
go run ./examples/read -seed 127.0.0.1:47480 INDEX_ID
```

## What it does and what it doesn't

| | |
| --- | --- |
| Read | Entries, folders, history, links between indexes, files in full or in part |
| Search | By words, locally, over all entries of an index |
| Publish | Files, folders, metadata with a schema, and edits of an existing index |
| Keys | One key, or [several with separate roles](docs/publishing-keys.md) |
| Private indexes | Peering keys, encryption and invites |
| Find peers | By address, through a seed, or on the local network |
| Transfer | Small records and files many at a time, and [compressed](docs/networking.md#compression) where that is faster |

These parts of Nova are **not** included: finding peers through the public libp2p network, NAT traversal, bridges to
BitTorrent and others, preservation groups, search on remote peers, and SPARQL. To read a public index over the internet you
therefore need the address of a node or seed that has it.

## Guides

- [Get started](docs/getting-started.md)
- [Publish and edit](docs/publishing.md)
- [Publishing keys and roles](docs/publishing-keys.md)
- [Private indexes](docs/private-indexes.md)
- [Peers and servers](docs/networking.md)
- [Compatibility](docs/compatibility.md)

There are sister libraries for [TypeScript](https://github.com/tensorworks-net/nova-typescript) and
[Python](https://github.com/tensorworks-net/nova-python). [MIT license](LICENSE).

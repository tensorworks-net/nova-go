# Get started

## Connect

A `Client` needs to know at least one place to look for peers.

```go
client, err := nova.NewClient(ctx, nova.ClientOptions{
	Peers: []string{"192.0.2.1:40000"}, // TCP address of a node
	Seeds: []string{"192.0.2.1:47480"}, // UDP address of a node that introduces others
	LAN:   true,                        // listen on the local network
})
```

With seeds or `LAN`, `NewClient` waits for answers, for `DiscoveryTime` at most (5 seconds by default). With `LAN` it always
waits that long, because it cannot know how many nodes there are. Keep the client for as long as you need it. It can be used
from many goroutines.

## Open

`Open` takes an index ID, a `nova:` URL or an invite. It asks all peers for the newest version and checks the whole history.

```go
index, err := client.Open(ctx, id, &nova.OpenOptions{
	TrustedSigner: &publisher, // fails unless this key founded the index
	Since:         &lastSeen,  // fails unless the index continues this version
})
```

An index ID already fixes who founded the index. `TrustedSigner` protects you if the ID itself came from someone you don't
trust. Save `index.ID()` and pass it as `Since` next time. Then a peer cannot give you an older version without you noticing.
Peers can always withhold a new version, so no answer proves that you have the latest one.

## Entries

```go
for entry, err := range index.Entries(ctx) { /* ... */ }
for entry, err := range index.Search(ctx, "synth 1984") { /* ... */ }
entry, err := index.Entry(ctx, 12)
```

An entry is a file, a folder (`entry.Folder != nil`) or another index (`entry.Listed != nil`). `entry.Fields` holds the
metadata. Whole numbers are `int64`, and `uint64` if they need it. Numbers with a fraction are `float64`.

`Search` reads all entries of the index on this side. It misses nothing, and is slow for very large indexes on distant peers.

## Files

```go
path, err := index.Download(ctx, entry, "downloads") // a file, or a folder with all its files

file, ok := entry.File()
reader, err := index.Open(ctx, file) // io.ReadSeeker and io.ReaderAt
files, err := index.Files(ctx, folder)
err = index.DownloadFile(ctx, files[0], "a.txt")
```

`Download` replaces characters in names that could lead outside the folder or that a system does not allow. If you make paths
from names yourself, do the same: the publisher chose them. A file appears under its name only once it is complete and checked.

`entry.Source` is set for files that also exist elsewhere, such as in a torrent. If `file.Native()` is false they exist only
there, and this package cannot fetch them.

## Errors

Use `errors.Is`.

| Error | Meaning |
| --- | --- |
| `ErrUnavailable` | No peer has it now. Try again later |
| `ErrNotFound` | It does not exist in this version, which is proven |
| `ErrInvalid` | Broken or forged data, or an argument that Nova does not allow |
| `ErrUntrusted` | Another key than `TrustedSigner` founded the index |
| `ErrConflict` | The version does not continue the one you have, or two signed histories exist |
| `ErrPermission` | The signers may not make this change |
| `ErrNoKey` | A peering key, encryption key or passphrase is missing or wrong |
| `ErrUnchanged` | There is nothing to publish |

A bad peer does not cause an error as long as another one has the data.

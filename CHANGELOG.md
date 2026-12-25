# Changelog

## 0.1.0 (2026-12-25)

The first release lets Go programs read, search, publish and serve Nova indexes and download files.
It supports publishing policies, private indexes and discovery through seeds and the local network.

- Peers compress what they send with zstd when it arrives sooner that way. `NoCompression` turns it off for a client or a server.
- Clients read records, tree nodes and small files many at a time instead of one per round trip.
- Both changed the protocol, and the handshake is now `NOVAID03`. Peers with the earlier `NOVAID02` cannot connect.

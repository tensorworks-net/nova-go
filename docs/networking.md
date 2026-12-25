# Peers and servers

## Serve

```go
server, err := nova.Serve(ctx, []nova.Share{{Store: store}}, &nova.ServerOptions{
	Addr:    ":47481", // TCP, for data
	UDPAddr: ":47480", // UDP, for discovery
	LAN:     true,
})
defer server.Close()
```

New versions are served about a second after they are published to the store. Without addresses the system picks free ports. For
readers on the internet, open both ports in the firewall. A server accepts 64 connections, and 16 from one address.

## How others find it

- **By address:** `ClientOptions.Peers` with the TCP address.
- **As a seed:** `ClientOptions.Seeds` with the UDP address, or `nova-cli --bootstrap 192.0.2.1:47480`. A seed also introduces
  the nodes that registered with it to each other. It uses IPv4.
- **On the local network:** with `LAN` on both sides. Nova apps on the network find it too. The system may ask for permission,
  and on Windows the firewall can block it.

The Nova apps also find each other through a public libp2p network. This package has no part in it. An app can still read from
your server if it knows it as a seed.

## Compression

A server compresses a reply with zstd if that brings it to the client sooner. It looks at the speed of the connection, its own
speed and how much the file shrinks, and sends files that don't shrink as they are. A client checks the hashes after unpacking,
and a reply can never unpack to more than the client asked for. `NoCompression` in `ClientOptions` or `ServerOptions` turns it
off, and one side is enough:

```go
client, err := nova.NewClient(ctx, nova.ClientOptions{Peers: peers, NoCompression: true})
```

The length of a compressed reply tells someone who watches the encrypted connection a little about its contents. Turn
compression off if that matters. Files of an encrypted index don't shrink, so they are sent as they are. Stores keep files
uncompressed.

## Trust

Connections are encrypted, and peers prove an identity. By default that is a new one each time. Set `Identity` to keep one. Reads
from a public index are visible to the peers that serve it. Use `Dial` to go through a proxy, which then has to handle TCP only,
because discovery does not use it.

`Timeout` applies to each step with one peer. Use the context for a limit on the whole call. If a peer fails or sends wrong
data, the client asks the next one.

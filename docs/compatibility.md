# Compatibility

This package implements the wire format in Nova's
[protocol specification](https://github.com/tensorworks-net/nova/blob/main/PROTOCOL.md). Its tests read indexes that Nova made,
and run against the Nova command-line client in both directions.

Both sides need the same handshake, which is `NOVAID03`. Peers with the earlier `NOVAID02`, in Nova or in this package, cannot
connect. Indexes and stores from before are still valid, with one key or with a publishing policy.

Requests for search, aggregation and routing on remote peers are optional in the protocol. This server answers them as "not
available", and Nova then does the work itself.

## Versions of this package

Before 1.0 a minor version can change the API. The changes are in the [changelog](../CHANGELOG.md). It supports the two latest
versions of Go from 1.26 on.

## Run the tests

```sh
go test -race ./...
NOVA_CLI=/path/to/nova-cli go test -run Nova .   # with the real client, also with compression off on either side
go test -fuzz FuzzParse -fuzztime 1m .
```

`testdata` has indexes that Nova made. Its keys are public and only for tests.

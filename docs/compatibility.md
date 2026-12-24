# Compatibility

This package implements the wire format in Nova's
[protocol specification](https://github.com/tensorworks-net/nova/blob/main/PROTOCOL.md). Its tests read indexes that Nova made,
and run against the Nova command-line client in both directions.

| Index | Older versions of Nova | Nova with shared publishing |
| --- | --- | --- |
| One key (the default) | Yes | Yes |
| With a publishing policy | No, they reject it | Yes |

Requests for search, aggregation and routing on remote peers are optional in the protocol. This server answers them as "not
available", and Nova then does the work itself.

## Versions of this package

Before 1.0 a minor version can change the API. The changes are in the [changelog](../CHANGELOG.md). It supports the two latest
versions of Go from 1.26 on.

## Run the tests

```sh
go test -race ./...
NOVA_CLI=/path/to/nova-cli go test -run Nova .   # with the real client
go test -fuzz FuzzParse -fuzztime 1m .
```

`testdata` has indexes that Nova made. Its keys are public and only for tests.

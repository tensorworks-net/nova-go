# Contributing

Run `gofmt -l .`, `go vet ./...` and `go test -race ./...` before you open a pull request. Changes to the format or the network
code also need `NOVA_CLI=/path/to/nova-cli go test -run Nova .`, and come after a change of the
[specification](https://github.com/tensorworks-net/nova/blob/main/PROTOCOL.md).

## Release

1. Update `CHANGELOG.md`, commit and wait for CI.
2. `git tag v0.1.0 && git push origin v0.1.0`

A tag is all that Go needs. The release workflow tests the tag and asks the Go proxy for it, so that pkg.go.dev shows it. Never
move a tag that was pushed: the proxy keeps the first one.

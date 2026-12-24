// Package nova reads, publishes and serves Nova indexes: signed catalogs of
// files that peers share with each other. It is written in Go only and speaks
// the same protocol as the Nova apps.
//
// To read, make a [Client], [Client.Open] an index and range over
// [Index.Entries]. Everything is checked against the publisher's signatures and
// BLAKE3 hashes before it is returned, so peers do not have to be trusted.
//
// To publish, make a [Draft] in a [Store], add files, call [Draft.Publish] and
// share the store with [Serve]. A [Policy] lets several keys publish, with
// separate roles for adding and removing publishers.
//
// The package finds peers by address, through seeds and on the local network.
// It has no part in the public internet discovery (libp2p) of the Nova apps.
package nova

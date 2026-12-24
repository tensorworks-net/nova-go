package nova_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"strings"

	nova "github.com/tensorworks-net/nova-go"
)

// Publish an index, serve it and read it back.
func Example() {
	ctx := context.Background()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	store := &nova.MemoryStore{}
	draft, err := nova.NewDraft(store, "Field recordings", nil)
	if err != nil {
		log.Fatal(err)
	}
	_, err = draft.Add(ctx, "rain.txt", strings.NewReader("drip"), map[string]any{"place": "Oslo"})
	if err != nil {
		log.Fatal(err)
	}
	published, err := draft.Publish(ctx, key)
	if err != nil {
		log.Fatal(err)
	}
	server, err := nova.Serve(ctx, []nova.Share{{Store: store}}, &nova.ServerOptions{Addr: "127.0.0.1:0"})
	if err != nil {
		log.Fatal(err)
	}
	defer server.Close()

	client, err := nova.NewClient(ctx, nova.ClientOptions{Peers: []string{server.Addr().String()}})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	index, err := client.Open(ctx, published.IndexID().String(), nil)
	if err != nil {
		log.Fatal(err)
	}
	for entry, err := range index.Search(ctx, "oslo") {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(index.Name, "/", entry.Name, entry.Size)
	}
	// Output: Field recordings / rain.txt 4
}

// Let a second person publish, without giving them control of the index.
func ExampleDraft_ChangePolicy() {
	ctx := context.Background()
	_, owner, _ := ed25519.GenerateKey(rand.Reader)
	_, writer, _ := ed25519.GenerateKey(rand.Reader)
	ownerKey, _ := nova.PublicKeyOf(owner)
	writerKey, _ := nova.PublicKeyOf(writer)

	draft, err := nova.NewDraft(&nova.MemoryStore{}, "Shared", nil)
	if err != nil {
		log.Fatal(err)
	}
	index, err := draft.Publish(ctx, owner)
	if err != nil {
		log.Fatal(err)
	}
	policy := index.Policy()
	policy.Publish = nova.KeysOf(1, ownerKey, writerKey)
	if index, err = draft.ChangePolicy(ctx, index.ID(), policy, owner); err != nil {
		log.Fatal(err)
	}

	_ = draft.Rename("Shared by two")
	if index, err = draft.Publish(ctx, writer); err != nil {
		log.Fatal(err)
	}
	fmt.Println(index.Name, index.Signers()[0] == writerKey)

	policy.Publish = nova.KeysOf(1, writerKey)
	_, err = draft.ChangePolicy(ctx, index.ID(), policy, writer)
	fmt.Println(errors.Is(err, nova.ErrPermission))
	// Output:
	// Shared by two true
	// true
}

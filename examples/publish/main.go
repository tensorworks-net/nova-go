// Publish puts files into an index and serves it until Ctrl+C. Run it again
// with the same folder to publish more files.
//
//	go run ./examples/publish -name "My files" photo.jpg notes/
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"

	nova "github.com/tensorworks-net/nova-go"
)

func main() {
	dir := flag.String("dir", "nova-data", "folder for the key and the published data")
	name := flag.String("name", "My files", "name of a new index")
	udp := flag.String("udp", ":47480", "discovery address, which readers use as their seed")
	lan := flag.Bool("lan", false, "announce the index on the local network")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, *dir, *name, *udp, *lan, flag.Args()); err != nil {
		log.Fatal(err)
	}
}

func signingKey(path string) (ed25519.PrivateKey, error) {
	key, err := nova.LoadKey(path, "")
	if !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	if _, key, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	return key, nova.SaveKey(path, key, "")
}

func draft(ctx context.Context, store nova.Store, name string) (*nova.Draft, error) {
	heads, err := store.Heads(ctx)
	if err != nil {
		return nil, err
	}
	for id := range heads { // this program keeps one index in its store
		index, err := nova.OpenStored(ctx, store, id, nova.IndexKeys{})
		if err != nil {
			return nil, err
		}
		return index.Edit(ctx, store)
	}
	return nova.NewDraft(store, name, nil)
}

func run(ctx context.Context, dir, name, udp string, lan bool, paths []string) error {
	store, err := nova.OpenDir(dir)
	if err != nil {
		return err
	}
	key, err := signingKey(filepath.Join(dir, "key.json"))
	if err != nil {
		return err
	}
	d, err := draft(ctx, store, name)
	if err != nil {
		return err
	}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		if info.IsDir() {
			_, err = d.AddFolder(ctx, filepath.Base(p), os.DirFS(p), nil)
		} else {
			_, err = d.AddFile(ctx, p, nil)
		}
		if err != nil {
			return err
		}
	}
	index, err := d.Publish(ctx, key)
	if err != nil && !errors.Is(err, nova.ErrUnchanged) {
		return err
	}
	if index != nil {
		fmt.Printf("Published version %d of %q\n", index.Sequence, index.Name)
	}
	heads, err := store.Heads(ctx)
	if err != nil {
		return err
	}
	server, err := nova.Serve(ctx, []nova.Share{{Store: store}}, &nova.ServerOptions{UDPAddr: udp, LAN: lan})
	if err != nil {
		return err
	}
	defer server.Close()
	for id := range heads {
		fmt.Printf("Index %s\n", id)
	}
	fmt.Printf("Serving on TCP %s, seed %s. Press Ctrl+C to stop.\n", server.Addr(), server.UDPAddr())
	<-ctx.Done()
	return nil
}

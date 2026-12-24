// Read lists or searches an index and can download what it finds.
//
//	go run ./examples/read -seed 192.0.2.1:47480 -search rain -to downloads INDEX
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"

	nova "github.com/tensorworks-net/nova-go"
)

func main() {
	seed := flag.String("seed", "", "UDP address of a node, as host:port")
	search := flag.String("search", "", "words to look for")
	to := flag.String("to", "", "folder for downloads")
	flag.Parse()
	if flag.NArg() != 1 {
		log.Fatal("usage: read [flags] INDEX")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, *seed, *search, *to, flag.Arg(0)); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, seed, search, to, ref string) error {
	options := nova.ClientOptions{LAN: seed == ""}
	if seed != "" {
		options.Seeds = []string{seed}
	}
	client, err := nova.NewClient(ctx, options)
	if err != nil {
		return err
	}
	defer client.Close()
	index, err := client.Open(ctx, ref, nil)
	if err != nil {
		return err
	}
	fmt.Printf("%s, version %d, founded by %s\n", index.Name, index.Sequence, index.Signer)
	for entry, err := range index.Search(ctx, search) {
		if err != nil {
			return err
		}
		fmt.Printf("%6d  %12d  %s\n", entry.ID, entry.Size, entry.Name)
		if _, isFile := entry.File(); to != "" && (isFile || entry.Folder != nil) {
			path, err := index.Download(ctx, entry, to)
			if err != nil {
				return err
			}
			fmt.Println("        saved", path)
		}
	}
	return nil
}

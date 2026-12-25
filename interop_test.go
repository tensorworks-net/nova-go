package nova

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cli runs the reference implementation. Set NOVA_CLI to its path for these tests.
type cli struct {
	t    *testing.T
	path string
	dir  string
	net  []string
}

func newCLI(t *testing.T, network ...string) *cli {
	t.Helper()
	path := os.Getenv("NOVA_CLI")
	if path == "" {
		t.Skip("NOVA_CLI is not set")
	}
	return &cli{t, path, t.TempDir(), network}
}

func (c *cli) command(ctx context.Context, args ...string) *exec.Cmd {
	all := append([]string{"--data-dir", c.dir, "--no-lan", "--no-internet"}, c.net...)
	cmd := exec.CommandContext(ctx, c.path, append(all, args...)...)
	cmd.Env = append(os.Environ(), "NOVA_KEYSTORE=0", "HOME="+c.dir)
	return cmd
}

func (c *cli) run(out any, args ...string) {
	c.t.Helper()
	c.input("", out, args...)
}

func (c *cli) input(stdin string, out any, args ...string) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(c.t.Context(), 40*time.Second)
	defer cancel()
	cmd := c.command(ctx, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		c.t.Fatalf("nova-cli %v: %v\n%s", args, err, stderr.String())
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			c.t.Fatalf("nova-cli %v: %v\n%s", args, err, data)
		}
	}
}

func freeUDP(t *testing.T) string {
	t.Helper()
	c := must(net.ListenPacket("udp4", "127.0.0.1:0"))(t)
	defer c.Close()
	return fmt.Sprint(c.LocalAddr().(*net.UDPAddr).Port)
}

func (c *cli) serve(port string) {
	c.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := c.command(ctx, "serve")
	if err := cmd.Start(); err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { cancel(); _ = cmd.Wait() })
}

type cliIndex struct {
	ID        string    `json:"id"`
	IndexID   string    `json:"index_id"`
	PublicKey PublicKey `json:"public_key"`
}

// Nova publishes and serves, this package reads.
func TestReadFromNova(t *testing.T) {
	for _, mode := range []string{"single", "policy", "private"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			port := freeUDP(t)
			c := newCLI(t, "--seed-port", port, "--wait", "0")
			in := t.TempDir()
			data := lcg(2<<20 + 5000)
			for name, b := range map[string][]byte{"big.bin": data, "dir/a.txt": []byte("a"), "dir/sub/b.txt": []byte("b")} {
				p := filepath.Join(in, name)
				_ = os.MkdirAll(filepath.Dir(p), 0o755)
				if err := os.WriteFile(p, b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var key, ix, version cliIndex
			c.run(&key, "keygen", "owner", "--unprotected")
			create := []string{"create", "From Nova"}
			if mode == "private" {
				create = append(create, "--private", "--encrypted")
			}
			c.run(&ix, create...)
			c.run(nil, "add", ix.ID, filepath.Join(in, "big.bin"), filepath.Join(in, "dir"))
			publish := []string{"publish", ix.ID, "owner"}
			if mode == "policy" {
				p := filepath.Join(in, "policy.json")
				if err := os.WriteFile(p, must(json.Marshal(SingleKey(key.PublicKey)))(t), 0o644); err != nil {
					t.Fatal(err)
				}
				publish = append(publish, "--policy", p)
			}
			c.run(&version, publish...)
			ref := version.IndexID
			if mode == "private" {
				var out map[string]any
				c.run(&out, "invite", ix.ID)
				ref = out["invite"].(string)
			}
			c.serve(port)
			client := newClient(t, ClientOptions{Seeds: []string{"127.0.0.1:" + port}, DiscoveryTime: 20 * time.Second})
			got := must(client.Open(t.Context(), ref, &OpenOptions{TrustedSigner: &key.PublicKey}))(t)
			if got.HasPolicy() != (mode == "policy") {
				t.Fatal("wrong kind of index")
			}
			out := t.TempDir()
			for e, err := range got.Entries(t.Context()) {
				if err != nil {
					t.Fatal(err)
				}
				must(got.Download(t.Context(), e, out))(t)
			}
			if !bytes.Equal(must(os.ReadFile(filepath.Join(out, "big.bin")))(t), data) ||
				string(must(os.ReadFile(filepath.Join(out, "dir/sub/b.txt")))(t)) != "b" {
				t.Fatal("wrong contents")
			}
		})
	}
}

// This package publishes and serves, Nova follows and downloads.
func TestNovaReads(t *testing.T) {
	for _, mode := range []string{"single", "policy", "private"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			store := must(OpenDir(t.TempDir()))(t)
			var keys IndexKeys
			if mode == "private" {
				keys = IndexKeys{Peering: NewSecretKey(), Encryption: NewSecretKey()}
			}
			d := must(NewDraft(store, "From Go", &DraftOptions{Keys: keys, Config: Config{Schema: map[string]FieldType{"year": Integer}}}))(t)
			data := lcg(2<<20 + 5000)
			big := must(d.Add(ctx, "big.bin", bytes.NewReader(data), map[string]any{"year": 1984, "note": "synth"}))(t)
			dir := t.TempDir()
			_ = os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
			_ = os.WriteFile(filepath.Join(dir, "sub", "b.txt"), []byte("b"), 0o644)
			folder := must(d.AddFolder(ctx, "dir", os.DirFS(dir), nil))(t)
			for i := range 300 {
				must(d.Add(ctx, fmt.Sprintf("n%d", i), strings.NewReader(fmt.Sprint(i)), nil))(t)
			}
			key, pub := newKey(t)
			var ix *Index
			if mode == "policy" {
				second, secondPub := newKey(t)
				p := SingleKey(pub)
				p.Publish = KeysOf(2, pub, secondPub)
				first := must(d.PublishFirst(ctx, p, key, second))(t)
				p.Publish = KeysOf(1, pub, secondPub)
				must(d.ChangePolicy(ctx, first.ID(), p, key))(t)
				must(d.Add(ctx, "later", strings.NewReader("later"), nil))(t)
				ix = must(d.Publish(ctx, second))(t)
			} else {
				ix = must(d.Publish(ctx, key))(t)
			}
			s := startServer(t, Share{store, keys.Peering})
			c := newCLI(t, "--bootstrap", s.UDPAddr().String(), "--wait", "2")
			if mode == "private" { // Nova takes secrets from standard input only
				c.input(ix.Invite().Text()+"\n", nil, "follow", "-", "--trust", pub.String())
			} else {
				c.run(nil, "follow", ix.IndexID().String(), "--trust", pub.String())
			}
			var hits any
			c.run(&hits, "search", "synth", "--index", ix.IndexID().String())
			if text := fmt.Sprint(hits); !strings.Contains(text, "big.bin") {
				t.Fatal(text)
			}
			out := t.TempDir()
			for _, id := range []uint64{big.ID, folder.ID} {
				c.run(nil, "download", ix.IndexID().String(), fmt.Sprint(id), "-o", out)
			}
			found := map[string][]byte{}
			_ = filepath.WalkDir(out, func(p string, e os.DirEntry, err error) error {
				if err == nil && !e.IsDir() {
					found[filepath.Base(p)], _ = os.ReadFile(p)
				}
				return nil
			})
			if !bytes.Equal(found["big.bin"], data) || string(found["b.txt"]) != "b" {
				t.Fatalf("wrong contents: %d files", len(found))
			}
		})
	}
}

// Compression works in both directions, and either side can turn it off.
func TestNovaCompression(t *testing.T) {
	newCLI(t) // or skip
	for _, cliOff := range []bool{false, true} {
		for _, goOff := range []bool{false, true} {
			dir, big := t.TempDir(), text(2<<20+5000)
			files := map[string][]byte{"big.txt": big}
			for i := range 100 {
				files[fmt.Sprintf("folder/%d/%d.txt", i%3, i)] = sample(i)
			}
			for name, b := range files {
				p := filepath.Join(dir, name)
				_ = os.MkdirAll(filepath.Dir(p), 0o755)
				if err := os.WriteFile(p, b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			check := func(t *testing.T, received int64, found map[string][]byte) {
				t.Helper()
				for name, b := range files {
					if !bytes.Equal(found[filepath.Base(name)], b) {
						t.Fatalf("%s differs", name)
					}
				}
				t.Logf("%d bytes for a file of %d", received, len(big))
				if off := cliOff || goOff; off && received < int64(len(big)) || !off && received > int64(len(big))/2 {
					t.Error("the amount does not fit the settings")
				}
			}
			tree := func(dir string) map[string][]byte {
				found := map[string][]byte{}
				_ = filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
					if err == nil && !e.IsDir() {
						found[filepath.Base(p)], _ = os.ReadFile(p)
					}
					return nil
				})
				return found
			}
			names := map[bool]string{false: "on", true: "off"}
			setting, mode := names[cliOff], fmt.Sprintf("cli=%s,go=%s", names[cliOff], names[goOff])

			t.Run("Nova sends,"+mode, func(t *testing.T) {
				t.Parallel()
				port := freeUDP(t)
				c := newCLI(t, "--seed-port", port, "--wait", "0")
				c.run(nil, "compression", setting)
				var ix, version cliIndex
				c.run(nil, "keygen", "owner", "--unprotected")
				c.run(&ix, "create", "From Nova")
				c.run(nil, "add", ix.ID, filepath.Join(dir, "big.txt"), filepath.Join(dir, "folder"))
				c.run(&version, "publish", ix.ID, "owner")
				c.serve(port)
				var m meter
				client := newClient(t, ClientOptions{Seeds: []string{"127.0.0.1:" + port}, DiscoveryTime: 20 * time.Second, Dial: m.dial, NoCompression: goOff})
				got := must(client.Open(t.Context(), version.IndexID, nil))(t)
				out := t.TempDir()
				for e, err := range got.Entries(t.Context()) {
					if err != nil {
						t.Fatal(err)
					}
					must(got.Download(t.Context(), e, out))(t)
				}
				check(t, m.read.Load(), tree(out))
				if n := m.written.Load(); n > 40 {
					t.Errorf("%d messages for 102 files", n)
				}
			})
			t.Run("Nova receives,"+mode, func(t *testing.T) {
				t.Parallel()
				ctx := t.Context()
				store := &MemoryStore{}
				d := must(NewDraft(store, "From Go", nil))(t)
				file := must(d.AddFile(ctx, filepath.Join(dir, "big.txt"), nil))(t)
				folder := must(d.AddFolder(ctx, "folder", os.DirFS(filepath.Join(dir, "folder")), nil))(t)
				key, pub := newKey(t)
				id := must(d.Publish(ctx, key))(t).ID().String()
				s := must(Serve(ctx, []Share{{Store: store}}, &ServerOptions{Addr: "127.0.0.1:0", UDPAddr: "127.0.0.1:0", NoCompression: goOff}))(t)
				defer s.Close()
				seed, sent := relay(t, s)
				c := newCLI(t, "--bootstrap", seed, "--wait", "2")
				c.run(nil, "compression", setting)
				c.run(nil, "follow", id, "--trust", pub.String())
				out := t.TempDir()
				for _, e := range []Entry{file, folder} {
					c.run(nil, "download", id, fmt.Sprint(e.ID), "-o", out)
				}
				check(t, sent.Load(), tree(out))
			})
		}
	}
}

// relay stands between a server and its readers, and counts what the server sends. It returns the address of a seed that
// names the relay instead of the server.
func relay(t *testing.T, s *Server) (string, *atomic.Int64) {
	t.Helper()
	sent := new(atomic.Int64)
	tcp := must(net.Listen("tcp", "127.0.0.1:0"))(t)
	outside := must(net.ListenPacket("udp4", "127.0.0.1:0"))(t)
	inside := must(net.ListenPacket("udp4", "127.0.0.1:0"))(t)
	t.Cleanup(func() { _, _, _ = tcp.Close(), outside.Close(), inside.Close() })
	go func() {
		for {
			in, err := tcp.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", s.Addr().String())
			if err != nil {
				_ = in.Close()
				continue
			}
			pass := func(to, from net.Conn, count *atomic.Int64) {
				_, _ = io.Copy(to, io.TeeReader(from, counter{count}))
				_, _ = to.Close(), from.Close()
			}
			go pass(out, in, new(atomic.Int64))
			go pass(in, out, sent)
		}
	}()
	var reader atomic.Value // the one that spoke last
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := outside.ReadFrom(buf)
			if err != nil {
				return
			}
			reader.Store(from)
			_, _ = inside.WriteTo(buf[:n], s.UDPAddr())
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := inside.ReadFrom(buf)
			if err != nil {
				return
			}
			data := buf[:n]
			if m, ok := parseMessage(data); ok && m.kind == "PEERS" {
				m.args[0] = fmt.Sprint(tcp.Addr().(*net.TCPAddr).Port)
				data = datagram(m.kind, m.session, strings.Join(m.args, " "))
			}
			_, _ = outside.WriteTo(data, reader.Load().(net.Addr))
		}
	}()
	return outside.LocalAddr().String(), sent
}

type counter struct{ n *atomic.Int64 }

func (c counter) Write(p []byte) (int, error) {
	c.n.Add(int64(len(p)))
	return len(p), nil
}

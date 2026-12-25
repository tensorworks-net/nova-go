package nova

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sync/errgroup"
	"lukechampine.com/blake3"
)

// Index is one verified version of an index. All data that it returns is checked
// against the signatures of the publisher. It is safe for concurrent use.
type Index struct {
	*Version
	// Config holds the field types and semantics.
	Config Config

	src       source
	keys      IndexKeys
	sealer    *sealer
	directory directory
}

func openIndex(ctx context.Context, src source, v *Version, keys IndexKeys, since *Hash) (*Index, error) {
	found := since == nil
	err := verifyChain(ctx, v, src, func(old *Version) error {
		found = found || old.hash == *since
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%w: version %s does not continue %s", ErrConflict, v.hash, since)
	}
	data, err := src.object(ctx, v.Directory)
	if err != nil {
		return nil, err
	}
	d, err := decodeDirectory(data, v)
	if err != nil {
		return nil, err
	}
	ix := &Index{Version: v, src: src, keys: keys, sealer: newSealer(keys.Encryption), directory: d}
	if !ix.Readable() {
		return ix, nil
	}
	if data, err = src.object(ctx, d.schema); err != nil {
		return nil, err
	}
	if data, err = ix.sealer.open(data); err != nil {
		return nil, err
	}
	ix.Config, err = decodeConfig(data)
	return ix, err
}

// OpenStored opens the published version of an index in a store.
func OpenStored(ctx context.Context, s Store, id Hash, keys IndexKeys) (*Index, error) {
	heads, err := s.Heads(ctx)
	if err != nil {
		return nil, err
	}
	head, ok := heads[id]
	if !ok {
		return nil, fmt.Errorf("%w: index %s is not in this store", ErrNotFound, id)
	}
	data, err := storeSource{s}.object(ctx, head.Version)
	if err != nil {
		return nil, err
	}
	v, err := ParseVersion(data)
	if err != nil {
		return nil, err
	}
	if err := keys.check(v); err != nil {
		return nil, err
	}
	return openIndex(ctx, storeSource{s}, v, keys, nil)
}

// Readable reports whether the entries can be read, which needs the encryption key of an encrypted index.
func (ix *Index) Readable() bool { return ix.Encryption == nil || ix.keys.Encryption != nil }

// Invite returns what others need to open the index, with all keys that you have.
func (ix *Index) Invite() Invite { return Invite{ID: ix.IndexID(), Keys: ix.keys} }

// readEntries passes on the entries of these items in the same order.
func (ix *Index) readEntries(ctx context.Context, items []item, visit func(*Entry) error) error {
	if !ix.Readable() && len(items) > 0 {
		return fmt.Errorf("%w: this index is encrypted", ErrNoKey)
	}
	i := 0
	for data, err := range objects(ctx, ix.src, records(items)) {
		if err != nil {
			return err
		}
		e, err := ix.openEntry(data, items[i])
		if err != nil {
			return err
		}
		if err := visit(e); err != nil {
			return err
		}
		i++
	}
	return nil
}

func (ix *Index) openEntry(data []byte, it item) (*Entry, error) {
	if len(data) > 65536 {
		return nil, fmt.Errorf("%w: file record is too large", ErrInvalid)
	}
	data, err := ix.sealer.open(data)
	if err != nil {
		return nil, err
	}
	e, err := decodeEntry(data, ix.Encryption != nil, ix.Peering != nil, &ix.Config)
	if err != nil {
		return nil, err
	}
	e.ID, e.AddedAt, e.manifest = it.id, unixTime(it.addedAt), it.manifest
	return e, nil
}

var errStop = errors.New("stop")

// Entries returns all entries. They come in the order of the tree, which looks
// random but is the same every time. After an error the sequence ends.
func (ix *Index) Entries(ctx context.Context) iter.Seq2[*Entry, error] {
	return func(yield func(*Entry, error) bool) {
		err := walk(ctx, ix.src, []place{{link: ix.directory.metadata}}, false, func(items []item) error {
			return ix.readEntries(ctx, items, func(e *Entry) error {
				if !yield(e, nil) {
					return errStop
				}
				return nil
			})
		})
		if err != nil && err != errStop {
			yield(nil, err)
		}
	}
}

// Entry reads one entry without reading the others. It returns ErrNotFound if
// this version provably has no such entry.
func (ix *Index) Entry(ctx context.Context, id uint64) (*Entry, error) {
	key := entryKey(id)
	items, err := locate(ctx, ix.src, ix.directory.metadata, key.String(), false)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(items, func(it item) bool { return it.key == key })
	if i < 0 {
		return nil, fmt.Errorf("%w: entry %d is not in version %s", ErrNotFound, id, ix.hash)
	}
	var out *Entry
	err = ix.readEntries(ctx, items[i:i+1], func(e *Entry) error {
		out = e
		return nil
	})
	return out, err
}

// Search returns the entries that contain every word of the query, in the name,
// the fields or the paths of a folder. A word also matches the start of a longer
// one, in any case. It reads all entries, so it never misses one.
func (ix *Index) Search(ctx context.Context, query string) iter.Seq2[*Entry, error] {
	words := splitWords(query)
	return func(yield func(*Entry, error) bool) {
		for e, err := range ix.Entries(ctx) {
			if (err != nil || e.matches(words)) && !yield(e, err) {
				return
			}
		}
	}
}

// History returns this version and all before it, newest first.
func (ix *Index) History(ctx context.Context) iter.Seq2[*Version, error] {
	return func(yield func(*Version, error) bool) {
		err := verifyChain(ctx, ix.Version, ix.src, func(v *Version) error {
			if !yield(v, nil) {
				return errStop
			}
			return nil
		})
		if err != nil && err != errStop {
			yield(nil, err)
		}
	}
}

// At opens an earlier version from History.
func (ix *Index) At(ctx context.Context, v *Version) (*Index, error) {
	if v.IndexID() != ix.IndexID() {
		return nil, fmt.Errorf("%w: the version belongs to another index", ErrInvalid)
	}
	return openIndex(ctx, ix.src, v, ix.keys, nil)
}

// Files lists the files of a folder in the order of their paths.
func (ix *Index) Files(ctx context.Context, e *Entry) ([]File, error) {
	if e.Folder == nil {
		return nil, fmt.Errorf("%w: entry %q is not a folder", ErrInvalid, e.Name)
	}
	if !ix.Readable() {
		return nil, fmt.Errorf("%w: this index is encrypted", ErrNoKey)
	}
	r, err := ix.Open(ctx, File{Path: e.Name, Size: e.Folder.size, root: e.Folder.root, plain: e.Folder.plain})
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return decodeFiles(data, e, ix.Encryption != nil)
}

// Reader reads a file from peers as needed, and checks every part before
// returning it. It implements io.ReadSeeker and io.ReaderAt.
type Reader struct {
	ctx  context.Context
	ix   *Index
	file File

	at     int64
	part   []byte
	partAt int64
}

// Open starts reading a file. Nothing is fetched until the first read. The
// context applies to all reads.
func (ix *Index) Open(ctx context.Context, f File) (*Reader, error) {
	if f.root == nil {
		return nil, fmt.Errorf("%w: %q exists only outside of Nova", ErrUnavailable, f.Path)
	}
	if f.plain != nil && ix.sealer == nil {
		return nil, fmt.Errorf("%w: %q is encrypted", ErrNoKey, f.Path)
	}
	return &Reader{ctx: ctx, ix: ix, file: f, partAt: -1}, nil
}

// Size is the length of the file.
func (r *Reader) Size() int64 { return int64(r.file.Size) }

func (ix *Index) filePart(ctx context.Context, f File, start uint64) ([]byte, error) {
	data, err := ix.src.part(ctx, *f.root, f.Size, start)
	if err == nil && f.plain != nil {
		ix.sealer.xor(*f.plain, start, data)
	}
	return data, err
}

func (r *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.at >= r.Size() {
		return 0, io.EOF
	}
	start := r.at / rangeSize * rangeSize
	if r.partAt != start {
		data, err := r.ix.filePart(r.ctx, r.file, uint64(start))
		if err != nil {
			return 0, err
		}
		r.part, r.partAt = data, start
	}
	n := copy(p, r.part[r.at-start:])
	r.at += int64(n)
	return n, nil
}

// Seek implements io.Seeker.
func (r *Reader) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += r.at
	case io.SeekEnd:
		offset += r.Size()
	}
	if offset < 0 {
		return 0, errors.New("nova: seek before the start of the file")
	}
	r.at = offset
	return offset, nil
}

// ReadAt implements io.ReaderAt. Unlike Read it can be called concurrently.
func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("nova: negative offset")
	}
	done := 0
	for done < len(p) {
		at := off + int64(done)
		if at >= r.Size() {
			return done, io.EOF
		}
		start := at / rangeSize * rangeSize
		data, err := r.ix.filePart(r.ctx, r.file, uint64(start))
		if err != nil {
			return done, err
		}
		done += copy(p[done:], data[at-start:])
	}
	return done, nil
}

const downloadLanes = 4

// DownloadFile saves one file. It fetches several parts at a time, and replaces
// path only after the whole file has been checked.
func (ix *Index) DownloadFile(ctx context.Context, f File, path string) error {
	return ix.save(ctx, f, path, func(ctx context.Context, start uint64) ([]byte, error) { return ix.filePart(ctx, f, start) })
}

func (ix *Index) save(ctx context.Context, f File, path string, part func(context.Context, uint64) ([]byte, error)) (err error) {
	r, err := ix.Open(ctx, f)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".nova-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = tmp.Close()
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(downloadLanes)
	for start := uint64(0); start < f.Size && gctx.Err() == nil; start += rangeSize {
		g.Go(func() error {
			data, err := part(gctx, start)
			if err == nil {
				_, err = tmp.WriteAt(data, int64(start))
			}
			return err
		})
	}
	if err = g.Wait(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	want := *f.root
	if f.plain != nil {
		want = *f.plain
	}
	h := blake3.New(32, nil)
	if n, err := io.Copy(h, contextReader{ctx, io.NewSectionReader(tmp, 0, r.Size()+1)}); err != nil {
		return err
	} else if n != r.Size() || Hash(h.Sum(nil)) != want {
		return fmt.Errorf("%w: %q does not match its signed hash", ErrInvalid, f.Path)
	}
	if err = tmp.Chmod(0o644); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Download saves an entry into a directory under its own name and returns the
// path. Names come from the publisher, so characters that are special to a
// system are replaced. An existing file of that name is replaced.
func (ix *Index) Download(ctx context.Context, e *Entry, dir string) (string, error) {
	target := filepath.Join(dir, safeName(e.Name))
	if f, ok := e.File(); ok {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		return target, ix.DownloadFile(ctx, f, target)
	}
	if e.Folder == nil {
		return "", fmt.Errorf("%w: %q is an index, open it instead", ErrInvalid, e.Name)
	}
	files, err := ix.Files(ctx, e)
	if err != nil {
		return "", err
	}
	seen := map[string]string{}
	for _, f := range files {
		p := safePath(f.Path)
		// Some systems ignore case, so two paths could end up in one file.
		if other, ok := seen[strings.ToLower(p)]; ok {
			return "", fmt.Errorf("%w: %q and %q would be the same file", ErrInvalid, other, f.Path)
		}
		seen[strings.ToLower(p)] = f.Path
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return "", err
	}
	// A root keeps every path inside, even if there are symbolic links in the folder.
	root, err := os.OpenRoot(target)
	if err != nil {
		return "", err
	}
	defer root.Close()
	small := func(f File) bool { return f.root != nil && f.Size > 0 && f.Size <= smallFile }
	var list []wanted
	for _, f := range files {
		if small(f) {
			list = append(list, wanted{*f.root, f.Size})
		}
	}
	next, stop := iter.Pull2(objects(ctx, ix.src, list))
	defer stop()
	for _, f := range files {
		p := filepath.FromSlash(safePath(f.Path))
		if d := filepath.Dir(p); d != "." {
			if err := root.MkdirAll(d, 0o755); err != nil {
				return "", err
			}
		}
		part := func(ctx context.Context, start uint64) ([]byte, error) { return ix.filePart(ctx, f, start) }
		if small(f) {
			data, err, _ := next()
			if err != nil {
				return "", err
			}
			part = func(context.Context, uint64) ([]byte, error) {
				if f.plain != nil {
					data = bytes.Clone(data) // equal files share it
					ix.sealer.xor(*f.plain, 0, data)
				}
				return data, nil
			}
		}
		if err := ix.save(ctx, f, filepath.Join(target, p), part); err != nil {
			return "", err
		}
	}
	return target, nil
}

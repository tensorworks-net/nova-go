package nova

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"lukechampine.com/blake3"
)

// Object is a stored file or record.
type Object interface {
	io.ReaderAt
	io.Closer
	Size() int64
}

// Head is the latest published version of an index in a store.
type Head struct {
	Version Hash `json:"version"`
	// NextID is the lowest entry ID that was never used.
	NextID uint64 `json:"next_id"`
}

// Store keeps the objects of published indexes by hash. A store is either
// public or belongs to one peering key, since a Server shares all of it.
//
// Implementations must be safe for concurrent use.
type Store interface {
	// Put stores everything that r returns and gives its hash and size.
	Put(ctx context.Context, r io.Reader) (Hash, int64, error)
	// Open returns an error that matches ErrUnavailable if there is no such object.
	Open(ctx context.Context, h Hash) (Object, error)
	// Heads returns the published indexes by index ID.
	Heads(ctx context.Context) (map[Hash]Head, error)
	// SetHead replaces the head of an index. It returns an error that matches
	// ErrConflict unless the current version is previous, which is zero for a new index.
	SetHead(ctx context.Context, index, previous Hash, head Head) error
}

type memoryObject struct{ *bytes.Reader }

func (memoryObject) Close() error { return nil }

// MemoryStore keeps everything in memory. The zero value is ready to use.
type MemoryStore struct {
	mu      sync.RWMutex
	objects map[Hash][]byte
	heads   map[Hash]Head
}

// Put implements Store.
func (s *MemoryStore) Put(_ context.Context, r io.Reader) (Hash, int64, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return Hash{}, 0, err
	}
	h := Sum(data)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.objects == nil {
		s.objects = map[Hash][]byte{}
	}
	s.objects[h] = data
	return h, int64(len(data)), nil
}

// Open implements Store.
func (s *MemoryStore) Open(_ context.Context, h Hash) (Object, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, ok := s.objects[h]
	if !ok {
		return nil, fmt.Errorf("%w: object %s is not stored", ErrUnavailable, h)
	}
	return memoryObject{bytes.NewReader(data)}, nil
}

// Heads implements Store.
func (s *MemoryStore) Heads(context.Context) (map[Hash]Head, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[Hash]Head, len(s.heads))
	for k, v := range s.heads {
		out[k] = v
	}
	return out, nil
}

// SetHead implements Store.
func (s *MemoryStore) SetHead(_ context.Context, index, previous Hash, head Head) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.heads[index].Version != previous {
		return fmt.Errorf("%w: the index has another head", ErrConflict)
	}
	if s.heads == nil {
		s.heads = map[Hash]Head{}
	}
	s.heads[index] = head
	return nil
}

// DirStore keeps objects as files in a directory. Only one process at a time
// may publish to it.
type DirStore struct {
	dir string
	mu  sync.Mutex
}

// OpenDir opens a store, and creates the directory if needed.
func OpenDir(dir string) (*DirStore, error) {
	for _, sub := range []string{"objects", "heads"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	return &DirStore{dir: dir}, nil
}

func (s *DirStore) path(h Hash) string {
	name := h.String()
	return filepath.Join(s.dir, "objects", name[:2], name)
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Put implements Store.
func (s *DirStore) Put(ctx context.Context, r io.Reader) (h Hash, n int64, err error) {
	tmp, err := os.CreateTemp(filepath.Join(s.dir, "objects"), ".new-*")
	if err != nil {
		return h, 0, err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	hasher := blake3.New(32, nil)
	if n, err = io.Copy(io.MultiWriter(tmp, hasher), contextReader{ctx, r}); err != nil {
		return h, 0, err
	}
	hasher.Sum(h[:0])
	path := s.path(h)
	if info, err := os.Stat(path); err == nil && info.Size() == n {
		return h, n, nil
	}
	if err = tmp.Sync(); err != nil {
		return h, 0, err
	}
	if err = tmp.Close(); err != nil {
		return h, 0, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return h, 0, err
	}
	return h, n, os.Rename(tmp.Name(), path)
}

type fileObject struct {
	*os.File
	size int64
}

func (o fileObject) Size() int64 { return o.size }

// Open implements Store.
func (s *DirStore) Open(_ context.Context, h Hash) (Object, error) {
	f, err := os.Open(s.path(h))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: object %s is not stored", ErrUnavailable, h)
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return fileObject{f, info.Size()}, nil
}

func (s *DirStore) head(index Hash) (head Head, err error) {
	data, err := os.ReadFile(filepath.Join(s.dir, "heads", index.String()+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return head, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &head)
	}
	return head, err
}

// Heads implements Store.
func (s *DirStore) Heads(context.Context) (map[Hash]Head, error) {
	files, err := os.ReadDir(filepath.Join(s.dir, "heads"))
	if err != nil {
		return nil, err
	}
	out := map[Hash]Head{}
	for _, f := range files {
		name, ok := strings.CutSuffix(f.Name(), ".json")
		id, err := ParseHash(name)
		if !ok || err != nil {
			continue
		}
		if out[id], err = s.head(id); err != nil {
			return nil, fmt.Errorf("head of %s: %w", id, err)
		}
	}
	return out, nil
}

// SetHead implements Store.
func (s *DirStore) SetHead(_ context.Context, index, previous Hash, head Head) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, err := s.head(index)
	if err != nil {
		return err
	}
	if now.Version != previous {
		return fmt.Errorf("%w: the index has another head", ErrConflict)
	}
	data, err := json.Marshal(head)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Join(s.dir, "heads"), ".new-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.dir, "heads", index.String()+".json"))
}

func putBytes(ctx context.Context, s Store, data []byte) (Hash, error) {
	h, _, err := s.Put(ctx, bytes.NewReader(data))
	return h, err
}

// source supplies verified objects and ranges.
type source interface {
	// object returns a whole object of at most 1 MiB.
	object(ctx context.Context, h Hash) ([]byte, error)
	// ahead reads the first objects of a list together, as many as it finds useful. It returns those that it got and
	// the number that it tried.
	ahead(ctx context.Context, list []wanted) (map[Hash][]byte, int)
	// part returns the bytes from start, a multiple of 1 MiB, to the end of that MiB or of the file.
	part(ctx context.Context, h Hash, size, start uint64) ([]byte, error)
}

type storeSource struct{ Store }

func (s storeSource) object(ctx context.Context, h Hash) ([]byte, error) {
	o, err := s.Open(ctx, h)
	if err != nil {
		return nil, err
	}
	defer o.Close()
	if o.Size() > rangeSize {
		return nil, fmt.Errorf("%w: object is too large", ErrInvalid)
	}
	data := make([]byte, o.Size())
	if n, err := o.ReadAt(data, 0); n != len(data) {
		return nil, err
	}
	if Sum(data) != h {
		return nil, fmt.Errorf("%w: stored object %s is damaged", ErrInvalid, h)
	}
	return data, nil
}

// ahead leaves everything to object, because there are no round trips to save.
func (s storeSource) ahead(_ context.Context, list []wanted) (map[Hash][]byte, int) {
	return nil, len(list)
}

// part trusts the store, which hashed the file when it was added.
func (s storeSource) part(ctx context.Context, h Hash, size, start uint64) ([]byte, error) {
	o, err := s.Open(ctx, h)
	if err != nil {
		return nil, err
	}
	defer o.Close()
	if uint64(o.Size()) != size {
		return nil, fmt.Errorf("%w: stored file %s has the wrong size", ErrInvalid, h)
	}
	data := make([]byte, min(size-start, rangeSize))
	if n, err := o.ReadAt(data, int64(start)); n != len(data) {
		return nil, err
	}
	return data, nil
}

// copier stores every object that is read through it.
type copier struct {
	source
	to Store
}

func (c copier) object(ctx context.Context, h Hash) ([]byte, error) {
	data, err := c.source.object(ctx, h)
	if err == nil {
		_, err = putBytes(ctx, c.to, data)
	}
	return data, err
}

func (c copier) ahead(ctx context.Context, list []wanted) (map[Hash][]byte, int) {
	got, n := c.source.ahead(ctx, list)
	for h, data := range got {
		if _, err := putBytes(ctx, c.to, data); err != nil {
			delete(got, h) // object tries again and reports the problem
		}
	}
	return got, n
}

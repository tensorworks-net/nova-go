package nova

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"

	"lukechampine.com/blake3"
)

func unixTime(s uint64) time.Time { return time.Unix(int64(s), 0).UTC() }

// Draft is an editable copy of an index. Nothing is visible to others before
// Publish. A Draft is not safe for concurrent use.
type Draft struct {
	store   Store
	base    *Index // nil before the first version
	name    string
	config  Config
	keys    IndexKeys
	sealer  *sealer
	entries map[uint64]*Entry
	nextID  uint64
	changed bool
}

// DraftOptions holds the settings of a new index.
type DraftOptions struct {
	// Config declares field types and semantics. A zero Config is valid.
	Config Config
	// Keys makes the index private. They cannot be changed later. Losing the
	// encryption key means losing the contents.
	Keys IndexKeys
}

// NewDraft starts a new index. Its objects are kept in store.
func NewDraft(store Store, name string, o *DraftOptions) (*Draft, error) {
	if o == nil {
		o = &DraftOptions{}
	}
	if err := validName(name); err != nil {
		return nil, err
	}
	d := &Draft{store: store, name: name, config: o.Config, keys: o.Keys, sealer: newSealer(o.Keys.Encryption),
		entries: map[uint64]*Entry{}, nextID: 1, changed: true}
	if d.config.Depth == 0 {
		d.config.Depth = 1
	}
	return d, d.config.Validate()
}

// Edit starts a draft from a version, which can come from peers or from a
// store. It copies the records and the history to store, but no file contents.
func (ix *Index) Edit(ctx context.Context, store Store) (*Draft, error) {
	if !ix.Readable() {
		return nil, fmt.Errorf("%w: editing needs the encryption key", ErrNoKey)
	}
	src := copier{ix.src, store}
	base, err := openIndex(ctx, src, ix.Version, ix.keys, nil)
	if err != nil {
		return nil, err
	}
	data, err := ix.encode()
	if err != nil {
		return nil, err
	}
	if _, err = putBytes(ctx, store, data); err != nil {
		return nil, err
	}
	d := &Draft{store: store, base: base, name: ix.Name, config: ix.Config, keys: ix.keys, sealer: ix.sealer, entries: map[uint64]*Entry{}}
	// Peers and readers expect the trees and file lists of a version from whoever serves it.
	if err = walk(ctx, src, []place{{link: base.directory.content}}, true, func([]item) error { return nil }); err != nil {
		return nil, err
	}
	for e, err := range base.Entries(ctx) {
		if err != nil {
			return nil, err
		}
		if e.Folder != nil {
			if err := d.copyList(ctx, ix, e); err != nil {
				return nil, err
			}
		}
		d.entries[e.ID] = e
	}
	if d.nextID, err = d.findNextID(ctx); err != nil {
		return nil, err
	}
	for id := range d.entries {
		if id >= d.nextID {
			return nil, fmt.Errorf("%w: entry %d is beyond the ID counter", ErrInvalid, id)
		}
	}
	return d, nil
}

func (d *Draft) copyList(ctx context.Context, ix *Index, e *Entry) error {
	if o, err := d.store.Open(ctx, *e.Folder.root); err == nil {
		return o.Close()
	}
	stored := File{Path: e.Name, Size: e.Folder.size, root: e.Folder.root}
	r, err := ix.Open(ctx, stored)
	if err != nil {
		return err
	}
	h, _, err := d.store.Put(ctx, r)
	if err == nil && h != *e.Folder.root {
		err = fmt.Errorf("%w: file list of %q", ErrInvalid, e.Name)
	}
	return err
}

// findNextID makes sure that the ID of a removed entry is not used again.
func (d *Draft) findNextID(ctx context.Context) (uint64, error) {
	if a := d.base.authority; a != nil {
		return a.nextID, nil
	}
	heads, err := d.store.Heads(ctx)
	if err != nil {
		return 0, err
	}
	if h := heads[d.base.IndexID()]; h.Version == d.base.hash && h.NextID > 0 {
		return h.NextID, nil
	}
	// Versions without a policy do not record the counter, so look at all of them.
	next := uint64(1)
	for v, err := range d.base.History(ctx) {
		if err != nil {
			return 0, err
		}
		data, err := d.base.src.object(ctx, v.Directory)
		if err != nil {
			return 0, fmt.Errorf("finding unused entry IDs needs every old version: %w", err)
		}
		old, err := decodeDirectory(data, v)
		if err != nil {
			return 0, err
		}
		err = walk(ctx, d.base.src, []place{{link: old.metadata}}, false, func(items []item) error {
			for _, it := range items {
				next = max(next, it.id+1)
			}
			return nil
		})
		if err != nil {
			return 0, fmt.Errorf("finding unused entry IDs needs every old version: %w", err)
		}
	}
	return next, nil
}

// Name returns the name of the index.
func (d *Draft) Name() string { return d.name }

// Rename changes the name of the index.
func (d *Draft) Rename(name string) error {
	if err := validName(name); err != nil {
		return err
	}
	d.changed = d.changed || name != d.name
	d.name = name
	return nil
}

// Entries returns copies of the entries in the order in which they were added.
func (d *Draft) Entries() []Entry {
	out := make([]Entry, 0, len(d.entries))
	for _, e := range d.entries {
		out = append(out, *e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return int(int64(a.ID) - int64(b.ID)) })
	return out
}

// normalize turns the values that Go programs use into those of a decoded entry.
func normalize(v any) any {
	switch v := v.(type) {
	case int:
		return int64(v)
	case int8:
		return int64(v)
	case int16:
		return int64(v)
	case int32:
		return int64(v)
	case uint:
		return normalize(uint64(v))
	case uint8:
		return int64(v)
	case uint16:
		return int64(v)
	case uint32:
		return int64(v)
	case uint64:
		if v <= math.MaxInt64 {
			return int64(v)
		}
	case float32:
		return float64(v)
	case []string:
		out := make([]any, len(v))
		for i, s := range v {
			out[i] = s
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalize(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = normalize(item)
		}
		return out
	}
	return v
}

func (d *Draft) prepare(ctx context.Context, e *Entry) error {
	e.Fields, _ = normalize(e.Fields).(map[string]any)
	if e.Fields == nil {
		e.Fields = map[string]any{}
	}
	if err := e.validate(d.sealer != nil, d.keys.Peering != nil, &d.config); err != nil {
		return err
	}
	data, err := e.encode()
	if err != nil {
		return fmt.Errorf("%w: entry %q: %w", ErrInvalid, e.Name, err)
	}
	if data = d.sealer.seal(data); len(data) > 65536 {
		return fmt.Errorf("%w: the record of %q exceeds 64 KiB", ErrInvalid, e.Name)
	}
	e.manifest, err = putBytes(ctx, d.store, data)
	return err
}

func (d *Draft) add(ctx context.Context, e *Entry) (Entry, error) {
	if d.nextID > math.MaxInt64-1 {
		return Entry{}, fmt.Errorf("%w: no entry IDs left", ErrInvalid)
	}
	e.ID, e.AddedAt = d.nextID, time.Now().UTC().Truncate(time.Second)
	if err := d.prepare(ctx, e); err != nil {
		return Entry{}, err
	}
	d.entries[e.ID] = e
	d.nextID++
	d.changed = true
	return *e, nil
}

// putFile stores contents, encrypted if the index is. The result of open is read twice in that case.
func (d *Draft) putFile(ctx context.Context, name string, open func() (io.ReadCloser, error)) (File, error) {
	r, err := open()
	if err != nil {
		return File{}, err
	}
	defer func() { _ = r.Close() }()
	if d.sealer == nil {
		h, n, err := d.store.Put(ctx, r)
		return File{Path: name, Size: uint64(n), root: &h}, err
	}
	hasher := blake3.New(32, nil)
	if _, err := io.Copy(hasher, contextReader{ctx, r}); err != nil {
		return File{}, err
	}
	plain := Hash(hasher.Sum(nil))
	again, err := open()
	if err != nil {
		return File{}, err
	}
	defer again.Close()
	h, n, err := d.store.Put(ctx, &sealingReader{s: d.sealer, r: again, plain: plain, hash: blake3.New(32, nil)})
	return File{Path: name, Size: uint64(n), root: &h, plain: &plain}, err
}

// Add stores a file from memory or a stream. For an encrypted index a stream
// that is not an io.Seeker is first held in memory.
func (d *Draft) Add(ctx context.Context, name string, r io.Reader, fields map[string]any) (Entry, error) {
	open := func() (io.ReadCloser, error) { return io.NopCloser(r), nil }
	if d.sealer != nil {
		s, ok := r.(io.ReadSeeker)
		if !ok {
			data, err := io.ReadAll(contextReader{ctx, r})
			if err != nil {
				return Entry{}, err
			}
			s = bytes.NewReader(data)
		}
		start, err := s.Seek(0, io.SeekCurrent)
		if err != nil {
			return Entry{}, err
		}
		open = func() (io.ReadCloser, error) {
			_, err := s.Seek(start, io.SeekStart)
			return io.NopCloser(s), err
		}
	}
	f, err := d.putFile(ctx, name, open)
	if err != nil {
		return Entry{}, err
	}
	return d.add(ctx, &Entry{Name: name, Size: f.Size, Fields: fields, root: f.root, plain: f.plain})
}

// AddFile stores a file under its own name.
func (d *Draft) AddFile(ctx context.Context, file string, fields map[string]any) (Entry, error) {
	f, err := d.putFile(ctx, filepath.Base(file), func() (io.ReadCloser, error) { return os.Open(file) })
	if err != nil {
		return Entry{}, err
	}
	return d.add(ctx, &Entry{Name: f.Path, Size: f.Size, Fields: fields, root: f.root, plain: f.plain})
}

// AddFolder stores all files of a file system, such as os.DirFS(dir), as one
// entry. It fails on anything that is not a regular file or a directory. Empty
// directories are left out.
func (d *Draft) AddFolder(ctx context.Context, name string, fsys fs.FS, fields map[string]any) (Entry, error) {
	var files []listedFile
	var total uint64
	err := fs.WalkDir(fsys, ".", func(p string, item fs.DirEntry, err error) error {
		if err != nil || item.IsDir() {
			return err
		}
		if !item.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", p)
		}
		if len(files) >= maxListFiles {
			return fmt.Errorf("%w: a folder holds up to %d files", ErrInvalid, maxListFiles)
		}
		f, err := d.putFile(ctx, path.Clean(p), func() (io.ReadCloser, error) { return fsys.Open(p) })
		if err != nil {
			return err
		}
		if !validPath(f.Path) {
			return fmt.Errorf("%w: %q cannot be a path in a folder", ErrInvalid, p)
		}
		total += f.Size
		files = append(files, listedFile{File: f})
		return nil
	})
	if err != nil {
		return Entry{}, err
	}
	if len(files) == 0 {
		return Entry{}, fmt.Errorf("%w: the folder has no files", ErrInvalid)
	}
	slices.SortFunc(files, func(a, b listedFile) int { return bytes.Compare([]byte(a.Path), []byte(b.Path)) })
	data, err := encodeFiles(files)
	if err != nil {
		return Entry{}, err
	}
	list, err := d.putFile(ctx, name, func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
	if err != nil {
		return Entry{}, err
	}
	return d.add(ctx, &Entry{Name: name, Size: total, Fields: fields, Folder: &Folder{
		Count: uint64(len(files)), root: list.root, plain: list.plain, size: list.Size, words: pathWords(files),
	}})
}

// AddIndex lists another public index, so that readers can open it.
func (d *Draft) AddIndex(ctx context.Context, other *Index, fields map[string]any) (Entry, error) {
	if other.Peering != nil || other.Encryption != nil {
		return Entry{}, fmt.Errorf("%w: only public indexes can be listed", ErrInvalid)
	}
	return d.add(ctx, &Entry{Name: other.Name, Fields: fields, Listed: &ListedIndex{ID: other.IndexID(), Version: other.ID()}})
}

// Update changes the name and fields of an entry. Its contents and ID stay.
func (d *Draft) Update(ctx context.Context, id uint64, name string, fields map[string]any) error {
	old, ok := d.entries[id]
	if !ok {
		return fmt.Errorf("%w: no entry %d", ErrNotFound, id)
	}
	e := *old
	e.Name, e.Fields = name, fields
	if err := d.prepare(ctx, &e); err != nil {
		return err
	}
	d.changed = d.changed || e.manifest != old.manifest
	d.entries[id] = &e
	return nil
}

// Remove takes an entry out of the index. Earlier versions keep it.
func (d *Draft) Remove(id uint64) error {
	if _, ok := d.entries[id]; !ok {
		return fmt.Errorf("%w: no entry %d", ErrNotFound, id)
	}
	delete(d.entries, id)
	d.changed = true
	return nil
}

// Changed reports whether there is something to publish.
func (d *Draft) Changed() bool { return d.changed }

func ranges(items []item, root Hash, size uint64) []item {
	for start := uint64(0); start < size; start += rangeSize {
		items = append(items, rangeItem(root, size, start))
	}
	return items
}

func (d *Draft) build(ctx context.Context) (Hash, error) {
	var records, content []item
	for _, e := range d.entries {
		if e.Source != nil {
			return Hash{}, fmt.Errorf("%w: entry %q uses the outside source %q, which only Nova itself can publish", ErrInvalid, e.Name, e.Source.Kind)
		}
		records = append(records, entryItem(e.ID, uint64(e.AddedAt.Unix()), e.manifest))
		if e.root != nil {
			content = ranges(content, *e.root, e.Size)
		}
		if e.Folder != nil {
			content = ranges(content, *e.Folder.root, e.Folder.size)
			ix := &Index{Version: &Version{Encryption: d.keys.Encryption.mark("encryption")}, src: storeSource{d.store}, keys: d.keys, sealer: d.sealer}
			files, err := ix.Files(ctx, e)
			if err != nil {
				return Hash{}, err
			}
			for _, f := range files {
				content = ranges(content, *f.root, f.Size)
			}
		}
	}
	put := func(data []byte) (Hash, error) { return putBytes(ctx, d.store, data) }
	config, err := d.config.encode()
	if err != nil {
		return Hash{}, err
	}
	var dir directory
	if dir.schema, err = put(d.sealer.seal(config)); err != nil {
		return Hash{}, err
	}
	if dir.metadata, err = buildTree(records, d.config.Depth, put); err != nil {
		return Hash{}, err
	}
	if dir.content, err = buildTree(content, d.config.Depth, put); err != nil {
		return Hash{}, err
	}
	data, err := dir.encode()
	if err != nil {
		return Hash{}, err
	}
	return put(data)
}

// checkStore keeps private and public indexes apart, since a server shares a whole store.
func (d *Draft) checkStore(ctx context.Context) error {
	heads, err := d.store.Heads(ctx)
	if err != nil {
		return err
	}
	return checkRealm(ctx, d.store, heads, d.keys.Peering)
}

func checkRealm(ctx context.Context, s Store, heads map[Hash]Head, key *SecretKey) error {
	for id, h := range heads {
		data, err := storeSource{s}.object(ctx, h.Version)
		if err != nil {
			return err
		}
		v, err := ParseVersion(data)
		if err != nil {
			return err
		}
		if !sameHash(v.Peering, key.mark("peering")) {
			return fmt.Errorf("%w: index %s in this store has a different peering key. Use one store for public indexes and one for each peering key", ErrInvalid, id)
		}
	}
	return nil
}

// Publish signs the draft as the next version and makes it the head of its
// store. It needs as many signers as the policy of the index requires, and
// without a policy the one that founded it. On an error the draft and the
// published index stay as they were.
//
// Any crypto.Signer with an Ed25519 key works, such as ed25519.PrivateKey or a
// key in a hardware module.
func (d *Draft) Publish(ctx context.Context, signers ...crypto.Signer) (*Index, error) {
	var policy *Policy
	if d.base != nil && d.base.authority != nil {
		p := d.base.authority.policy
		policy = &p
	}
	return d.publish(ctx, policy, signers)
}

// PublishFirst publishes a new index with a publishing policy. The signers must
// meet both its Root and its Publish quorum. The root key that sorts first
// among them is recorded as the founder.
//
// Versions of Nova from before publishing policies reject such an index.
func (d *Draft) PublishFirst(ctx context.Context, policy Policy, signers ...crypto.Signer) (*Index, error) {
	if d.base != nil {
		return nil, fmt.Errorf("%w: this index is already published, use ChangePolicy", ErrConflict)
	}
	policy = policy.sorted()
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	return d.publish(ctx, &policy, signers)
}

func (d *Draft) publish(ctx context.Context, policy *Policy, signers []crypto.Signer) (*Index, error) {
	if !d.changed {
		return nil, ErrUnchanged
	}
	if err := d.checkStore(ctx); err != nil {
		return nil, err
	}
	root, err := d.build(ctx)
	if err != nil {
		return nil, err
	}
	next := &Version{
		Name: d.name, Directory: root, Count: uint64(len(d.entries)),
		Peering: d.keys.Peering.mark("peering"), Encryption: d.keys.Encryption.mark("encryption"),
	}
	if d.base != nil {
		if next, err = d.base.successor(next.Name, root, next.Count); err != nil {
			return nil, err
		}
	}
	if err := d.commit(ctx, next, policy, d.nextID, signers); err != nil {
		return nil, err
	}
	d.changed = false
	return d.base, nil
}

// ChangePolicy publishes new permissions. The contents stay the same, and
// unpublished changes stay in the draft. reviewed is the version whose policy
// you looked at, and must be the current one.
//
// Root keys can change everything. Mint keys can only add publishing keys, and
// revoke keys only remove them. An index without a policy gets one this way, signed by its only key.
func (d *Draft) ChangePolicy(ctx context.Context, reviewed Hash, policy Policy, signers ...crypto.Signer) (*Index, error) {
	if d.base == nil {
		return nil, fmt.Errorf("%w: publish the index first, with PublishFirst", ErrConflict)
	}
	if reviewed != d.base.hash {
		return nil, fmt.Errorf("%w: review the policy of version %s first", ErrConflict, d.base.hash)
	}
	policy = policy.sorted()
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if d.base.authority != nil && policy.Equal(d.base.Policy()) {
		return nil, ErrUnchanged
	}
	next, err := d.base.successor(d.base.Name, d.base.Directory, d.base.Count)
	if err != nil {
		return nil, err
	}
	id := d.nextID
	if a := d.base.authority; a != nil {
		id = a.nextID // new entries of the draft are not published yet
	}
	if err := d.commit(ctx, next, &policy, id, signers); err != nil {
		return nil, err
	}
	return d.base, nil
}

func (d *Draft) commit(ctx context.Context, next *Version, policy *Policy, nextID uint64, signers []crypto.Signer) error {
	data, v, err := next.sign(policy, nextID, signers)
	if err != nil {
		return err
	}
	if d.base != nil {
		if err := v.follows(d.base.Version); err != nil {
			return err
		}
	}
	heads, err := d.store.Heads(ctx)
	if err != nil {
		return err
	}
	previous := heads[v.IndexID()].Version
	if !previous.IsZero() && (d.base == nil || previous != d.base.hash) {
		return fmt.Errorf("%w: the store has another version. Start again from that one", ErrConflict)
	}
	if h, err := putBytes(ctx, d.store, data); err != nil {
		return err
	} else if h != v.hash {
		return errors.New("nova: the store returned a wrong hash")
	}
	ix, err := openIndex(ctx, storeSource{d.store}, v, d.keys, nil)
	if err != nil {
		return err
	}
	if err := d.store.SetHead(ctx, v.IndexID(), previous, Head{Version: v.hash, NextID: d.nextID}); err != nil {
		return err
	}
	d.base = ix
	return nil
}

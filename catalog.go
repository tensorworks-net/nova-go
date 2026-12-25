package nova

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"sort"

	"github.com/tensorworks-net/nova-go/internal/cbor"
)

const (
	formatVersion = 3
	maxNode       = 32768
	maxLeaf       = 128
	maxTreeDepth  = 32
	maxFileSize   = 1<<56 - 1
	maxBlockSize  = 64 << 20
)

type link struct {
	root  Hash
	count uint64
}

func (l link) value() map[string]any { return map[string]any{"root": l.root[:], "count": l.count} }

func decodeLink(v any) (link, error) {
	r := newRecord("link", v)
	l := link{r.hash("root"), r.uint("count")}
	return l, r.done()
}

type directory struct {
	schema            Hash
	metadata, content link
	bridged, external uint64
}

func (d directory) encode() ([]byte, error) {
	return cbor.Marshal(map[string]any{
		"format": formatVersion, "schema": d.schema[:], "metadata": d.metadata.value(), "content": d.content.value(),
		"bridged": d.bridged, "external_only": d.external,
	})
}

func decodeObject(kind string, data []byte) (*record, error) {
	v, err := cbor.Unmarshal(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, kind, err)
	}
	return newRecord(kind, v), nil
}

func decodeDirectory(data []byte, v *Version) (directory, error) {
	var d directory
	r, err := decodeObject("directory", data)
	if err != nil {
		return d, err
	}
	if r.uint("format") != formatVersion {
		return d, fmt.Errorf("%w: unsupported index format", ErrInvalid)
	}
	d.schema, d.bridged, d.external = r.hash("schema"), r.uint("bridged"), r.uint("external_only")
	var err1, err2 error
	d.metadata, err1 = decodeLink(r.any("metadata"))
	d.content, err2 = decodeLink(r.any("content"))
	for _, err := range []error{r.done(), err1, err2} {
		if err != nil {
			return d, err
		}
	}
	private := v.Peering != nil || v.Encryption != nil
	if d.metadata.count != v.Count || d.content.count > 1<<52 || d.bridged > v.Count || d.external > v.Count-d.bridged ||
		private && d.bridged+d.external != 0 {
		return d, fmt.Errorf("%w: the directory does not match its version", ErrInvalid)
	}
	return d, nil
}

// item is a leaf of either tree.
type item struct {
	key   Hash
	value map[string]any
	// Metadata only.
	id, addedAt uint64
	manifest    Hash
	// Content only.
	root        Hash
	size, start uint64
	block       bool
}

func entryKey(id uint64) Hash {
	return derive("nova metadata v3", binary.BigEndian.AppendUint64(nil, id))
}

func rangeKey(root Hash, start uint64) Hash {
	return derive("nova range v3", root[:], binary.BigEndian.AppendUint64(nil, start))
}

func entryItem(id, addedAt uint64, manifest Hash) item {
	return item{key: entryKey(id), id: id, addedAt: addedAt, manifest: manifest,
		value: map[string]any{"file": map[string]any{"id": id, "added_at": addedAt, "manifest": manifest[:]}}}
}

func rangeItem(root Hash, size, start uint64) item {
	return item{key: rangeKey(root, start), root: root, size: size, start: start,
		value: map[string]any{"range": map[string]any{"root": root[:], "size": size, "start": start}}}
}

func decodeItem(v any, content bool) (item, error) {
	bad := func() (item, error) { return item{}, fmt.Errorf("%w: bad tree item", ErrInvalid) }
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 {
		return bad()
	}
	switch {
	case !content && m["file"] != nil:
		r := newRecord("file", m["file"])
		it := entryItem(r.uint("id"), r.uint("added_at"), r.hash("manifest"))
		if r.done() != nil || it.id == 0 || it.id > math.MaxInt64 || it.addedAt > math.MaxInt64 {
			return bad()
		}
		return it, nil
	case content && m["range"] != nil:
		r := newRecord("range", m["range"])
		it := rangeItem(r.hash("root"), r.uint("size"), r.uint("start"))
		if r.done() != nil || it.start >= it.size || it.size > maxFileSize || it.start%rangeSize != 0 {
			return bad()
		}
		return it, nil
	case content && m["block"] != nil:
		r := newRecord("block item", m["block"])
		b := newRecord("block", r.any("block"))
		algorithm, digest, size := b.text("algorithm"), b.bytes("digest"), b.uint("size")
		hintSize := r.uint("hint_size")
		r.hash("hint")
		r.uint("ordinal")
		if r.done() != nil || b.done() != nil || len(algorithm) < 1 || len(algorithm) > 24 || len(digest) < 1 || len(digest) > 64 ||
			size < 1 || size > maxBlockSize || hintSize < 1 || hintSize > 65536 {
			return bad()
		}
		address, err := cbor.Marshal(b.m)
		if err != nil {
			return bad()
		}
		return item{key: derive("nova block v3", address), value: m, block: true, size: size}, nil
	}
	return bad()
}

type child struct {
	digit byte
	link  link
}

type node struct {
	children []child
	items    []item
	leaf     bool
}

// decodeNode checks every rule of a node that is reached by a path of hexadecimal digits.
func decodeNode(data []byte, count uint64, prefix string, content bool) (node, error) {
	bad := func(why string) (node, error) { return node{}, fmt.Errorf("%w: tree node: %s", ErrInvalid, why) }
	if len(data) > maxNode {
		return bad("too large")
	}
	v, err := cbor.Unmarshal(data)
	m, ok := v.(map[string]any)
	if err != nil || !ok || len(m) != 1 {
		return bad("malformed")
	}
	if list, ok := m["branch"].([]any); ok {
		if len(prefix) >= maxTreeDepth || len(list) < 1 || len(list) > 16 {
			return bad("bad branch")
		}
		n, total, last := node{}, uint64(0), -1
		for _, v := range list {
			r := newRecord("child", v)
			digit := r.uint("digit")
			l, err := decodeLink(r.any("link"))
			if err != nil || r.done() != nil || digit > 15 || int(digit) <= last || l.count == 0 || total+l.count < total {
				return bad("bad child")
			}
			last, total = int(digit), total+l.count
			n.children = append(n.children, child{byte(digit), l})
		}
		if total != count {
			return bad("wrong count")
		}
		return n, nil
	}
	list, ok := m["leaf"].([]any)
	if !ok || len(list) > maxLeaf || uint64(len(list)) != count {
		return bad("bad leaf")
	}
	n, last := node{leaf: true}, ""
	for _, v := range list {
		it, err := decodeItem(v, content)
		if err != nil {
			return node{}, err
		}
		key := it.key.String()
		if key <= last || key[:len(prefix)] != prefix {
			return bad("misplaced item")
		}
		last = key
		n.items = append(n.items, it)
	}
	return n, nil
}

const digits = "0123456789abcdef"

func readNode(ctx context.Context, src source, l link, prefix string, content bool) (node, error) {
	data, err := src.object(ctx, l.root)
	if err != nil {
		return node{}, err
	}
	return decodeNode(data, l.count, prefix, content)
}

// locate returns the leaf on the path of a key, or nil if the tree proves that there is none.
func locate(ctx context.Context, src source, l link, key string, content bool) ([]item, error) {
	for depth := 0; ; depth++ {
		n, err := readNode(ctx, src, l, key[:depth], content)
		if err != nil || n.leaf {
			return n.items, err
		}
		if depth == len(key) {
			return nil, fmt.Errorf("%w: the path does not end in a leaf", ErrInvalid)
		}
		i := slices.IndexFunc(n.children, func(c child) bool { return digits[c.digit] == key[depth] })
		if i < 0 {
			return nil, nil
		}
		l = n.children[i].link
	}
}

// place is a link in a tree and the path to it.
type place struct {
	link
	prefix string
}

// neighbors is the number of items whose tree nodes are read together.
const neighbors = 4096

// walk visits all items below some links in key order. It reads small neighbors level by level instead of one by one,
// because every request costs a round trip.
func walk(ctx context.Context, src source, links []place, content bool, visit func([]item) error) error {
	for len(links) > 0 {
		n, count := 1, links[0].count
		for n < len(links) && count+links[n].count <= neighbors {
			count += links[n].count
			n++
		}
		level := links[:n]
		links = links[n:]
		var items []item
		for len(level) > 0 {
			list := make([]wanted, len(level))
			for i, p := range level {
				list[i] = wanted{p.root, typicalSize}
			}
			var below []place
			i := 0
			for data, err := range objects(ctx, src, list) {
				if err != nil {
					return err
				}
				prefix := level[i].prefix
				node, err := decodeNode(data, level[i].count, prefix, content)
				if err != nil {
					return err
				}
				items = append(items, node.items...)
				for _, c := range node.children {
					below = append(below, place{c.link, prefix + digits[c.digit:c.digit+1]})
				}
				i++
			}
			if count > neighbors {
				if err := walk(ctx, src, below, content, visit); err != nil {
					return err
				}
				below = nil
			}
			level = below
		}
		slices.SortFunc(items, func(a, b item) int { return bytes.Compare(a.key[:], b.key[:]) })
		if err := visit(items); err != nil {
			return err
		}
	}
	return nil
}

// buildTree stores the tree of these items, which it sorts. put stores one object.
func buildTree(items []item, depth int, put func([]byte) (Hash, error)) (link, error) {
	sort.Slice(items, func(i, j int) bool { return bytes.Compare(items[i].key[:], items[j].key[:]) < 0 })
	items = slices.CompactFunc(items, func(a, b item) bool { return a.key == b.key })
	var build func(items []item, level int) (link, error)
	build = func(items []item, level int) (link, error) {
		if len(items) <= maxLeaf && (level >= depth || len(items) == 0) {
			values := make([]any, len(items))
			for i, it := range items {
				values[i] = it.value
			}
			data, err := cbor.Marshal(map[string]any{"leaf": values})
			if err != nil {
				return link{}, err
			}
			if len(data) <= maxNode {
				root, err := put(data)
				return link{root, uint64(len(items))}, err
			}
		}
		if level >= maxTreeDepth {
			return link{}, fmt.Errorf("%w: tree is too deep", ErrInvalid)
		}
		var children []any
		for at := 0; at < len(items); {
			digit := hex.EncodeToString(items[at].key[level/2 : level/2+1])[level%2]
			end := at + sort.Search(len(items)-at, func(i int) bool {
				b := items[at+i].key[level/2]
				if level%2 == 0 {
					b >>= 4
				}
				return digits[b&15] > digit
			})
			l, err := build(items[at:end], level+1)
			if err != nil {
				return link{}, err
			}
			children = append(children, map[string]any{"digit": bytes.IndexByte([]byte(digits), digit), "link": l.value()})
			at = end
		}
		data, err := cbor.Marshal(map[string]any{"branch": children})
		if err != nil {
			return link{}, err
		}
		root, err := put(data)
		return link{root, uint64(len(items))}, err
	}
	return build(items, 0)
}

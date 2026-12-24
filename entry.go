package nova

import (
	"bytes"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tensorworks-net/nova-go/internal/cbor"
)

const (
	maxListSize  = 64 << 20
	maxListFiles = 250_000
	maxWords     = 16 << 10
)

// Entry is a file, a folder or another index in an index.
type Entry struct {
	// ID stays the same through edits and is never given to another entry.
	ID      uint64
	Name    string
	Size    uint64
	AddedAt time.Time
	// Fields holds nil, bool, int64, uint64 (above the int64 range), float64, string, []any and map[string]any.
	Fields map[string]any
	// Folder is set for a folder. Its files come from Index.Files.
	Folder *Folder
	// Listed is set for an entry that stands for another index.
	Listed *ListedIndex
	// Source is set if the contents also, or only, exist outside of Nova.
	Source *Source

	root, plain *Hash
	manifest    Hash
}

// Folder describes the file list of a folder.
type Folder struct {
	Count uint64

	root, plain *Hash
	size        uint64
	words       string
}

// ListedIndex refers to another public index.
type ListedIndex struct{ ID, Version Hash }

// Source describes contents outside of Nova, such as a torrent. This package
// shows it but does not download from it.
type Source struct {
	Kind  string
	Value any
}

// File is something that can be read: a file entry, or a file in a folder.
type File struct {
	// Path is the name of a file entry, or the path in its folder with "/" between its parts.
	Path string
	Size uint64

	root, plain *Hash
}

// Native reports whether Nova peers can supply the file. Others exist only at the Source of the entry.
func (f File) Native() bool { return f.root != nil }

// Root is the BLAKE3 hash of the file as it is stored. It is the hash of the
// encrypted file in an encrypted index. The second result is false if the file is not native.
func (f File) Root() (Hash, bool) {
	if f.root == nil {
		return Hash{}, false
	}
	return *f.root, true
}

// File returns the contents of a file entry. It reports false for folders and listed indexes.
func (e *Entry) File() (File, bool) {
	return File{Path: e.Name, Size: e.Size, root: e.root, plain: e.plain}, e.Folder == nil && e.Listed == nil
}

func (e *Entry) encode() ([]byte, error) {
	m := map[string]any{"name": e.Name, "size": e.Size, "fields": e.Fields}
	if e.Fields == nil {
		m["fields"] = map[string]any{}
	}
	if e.root != nil {
		m["root"] = e.root[:]
	}
	if e.plain != nil {
		m["plain"] = e.plain[:]
	}
	if f := e.Folder; f != nil {
		files := map[string]any{"root": f.root[:], "size": f.size, "count": f.Count, "words": f.words}
		if f.plain != nil {
			files["plain"] = f.plain[:]
		}
		m["files"] = files
	}
	if e.Listed != nil {
		m["source"] = map[string]any{"index": map[string]any{"id": e.Listed.ID[:], "version": e.Listed.Version[:]}}
	} else if e.Source != nil {
		m["source"] = map[string]any{e.Source.Kind: e.Source.Value}
	}
	data, err := cbor.Marshal(m)
	return append([]byte{typeFile}, data...), err
}

func validFileName(name string) bool {
	return name != "" && len(name) <= 4096 && !strings.Contains(name, "\x00") && utf8.ValidString(name)
}

// decodeEntry reads an unsealed file manifest and checks it against the settings of the index.
func decodeEntry(data []byte, encrypted, private bool, c *Config) (*Entry, error) {
	if len(data) == 0 || data[0] != typeFile {
		return nil, fmt.Errorf("%w: not a file record", ErrInvalid)
	}
	r, err := decodeObject("file record", data[1:])
	if err != nil {
		return nil, err
	}
	e := &Entry{
		Name: r.text("name"), Size: r.uint("size"), Fields: get[map[string]any](r, "fields"),
		root: r.optional("root"), plain: r.optional("plain"),
	}
	if r.has("files") {
		f := newRecord("file list", r.any("files"))
		e.Folder = &Folder{Count: f.uint("count"), size: f.uint("size"), words: f.text("words"), plain: f.optional("plain")}
		root := f.hash("root")
		e.Folder.root = &root
		if err := f.done(); err != nil {
			return nil, err
		}
	}
	if r.has("source") {
		m := get[map[string]any](r, "source")
		if len(m) != 1 {
			r.fail("source")
		}
		for kind, value := range m {
			if kind == "index" {
				s := newRecord("listed index", value)
				e.Listed = &ListedIndex{ID: s.hash("id"), Version: s.hash("version")}
				if err := s.done(); err != nil {
					return nil, err
				}
				continue
			}
			e.Source = &Source{Kind: kind, Value: value}
		}
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	return e, e.validate(encrypted, private, c)
}

func (e *Entry) validate(encrypted, private bool, c *Config) error {
	bad := func(why string) error { return fmt.Errorf("%w: entry %q: %s", ErrInvalid, e.Name, why) }
	if !validFileName(e.Name) || e.Size > maxFileSize {
		return bad("bad name or size")
	}
	switch {
	case e.Listed != nil:
		if e.Size != 0 || e.root != nil || e.plain != nil || e.Folder != nil {
			return bad("a listed index has no contents")
		}
	case e.Folder != nil:
		f := e.Folder
		if e.root != nil || e.plain != nil || f.size < 1 || f.size > maxListSize || f.Count < 1 || f.Count > maxListFiles || len(f.words) > maxWords {
			return bad("bad folder")
		}
		if (f.plain != nil) != encrypted {
			return bad("does not match the encryption of the index")
		}
	default:
		if e.root == nil && e.Source == nil {
			return bad("has no contents")
		}
		if (e.plain != nil) != encrypted || encrypted && e.root == nil {
			return bad("does not match the encryption of the index")
		}
	}
	if e.Source != nil && (encrypted || private) {
		return bad("private indexes cannot use outside sources")
	}
	if err := c.check(e.Fields); err != nil {
		return fmt.Errorf("entry %q: %w", e.Name, err)
	}
	return nil
}

func validPath(p string) bool {
	return p != "" && len(p) <= 4096 && !strings.Contains(p, "\x00") && utf8.ValidString(p) &&
		!slices.ContainsFunc(strings.Split(p, "/"), func(s string) bool { return s == "" || s == "." || s == ".." })
}

type listedFile struct {
	File
	torrent *uint64
}

func encodeFiles(files []listedFile) ([]byte, error) {
	list := make([]any, len(files))
	for i, f := range files {
		m := map[string]any{"path": f.Path, "size": f.Size}
		if f.root != nil {
			m["root"] = f.root[:]
		}
		if f.plain != nil {
			m["plain"] = f.plain[:]
		}
		if f.torrent != nil {
			m["file"] = *f.torrent
		}
		list[i] = m
	}
	return cbor.Marshal(list)
}

// hasTorrent reports whether the files of a folder carry their index in a torrent.
func (e *Entry) hasTorrent() bool {
	if e.Source == nil {
		return false
	}
	if e.Source.Kind == "usenet" || e.Source.Kind == "mirrors" {
		m, _ := e.Source.Value.(map[string]any)
		return m["torrent"] != nil
	}
	return true
}

func decodeFiles(data []byte, e *Entry, encrypted bool) ([]File, error) {
	bad := func() ([]File, error) { return nil, fmt.Errorf("%w: bad file list of folder %q", ErrInvalid, e.Name) }
	v, err := cbor.UnmarshalLimit(data, maxListSize)
	list, ok := v.([]any)
	if err != nil || !ok || uint64(len(list)) != e.Folder.Count {
		return bad()
	}
	torrent := e.hasTorrent()
	files, total := make([]File, 0, len(list)), uint64(0)
	for i, v := range list {
		r := newRecord("folder file", v)
		f := File{Path: r.text("path"), Size: r.uint("size"), root: r.optional("root"), plain: r.optional("plain")}
		number := r.has("file")
		if number {
			r.uint("file")
		}
		if r.done() != nil || !validPath(f.Path) || f.Size > maxFileSize || number != torrent || (f.plain != nil) != encrypted ||
			f.root == nil && (!torrent || encrypted) || i > 0 && files[i-1].Path >= f.Path {
			return bad()
		}
		if total += f.Size; total > maxFileSize {
			return bad()
		}
		files = append(files, f)
	}
	if total != e.Size {
		return bad()
	}
	return files, nil
}

func splitWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
}

// pathWords collects the search terms of a folder within the size limit.
func pathWords(files []listedFile) string {
	seen, used := map[string]bool{}, 0
collect:
	for _, f := range files {
		for _, w := range splitWords(f.Path) {
			if len(w) > 128 || seen[w] {
				continue
			}
			if used+len(w)+1 > maxWords {
				break collect
			}
			used += len(w) + 1
			seen[w] = true
		}
	}
	words := make([]string, 0, len(seen))
	for w := range seen {
		words = append(words, w)
	}
	slices.Sort(words)
	return strings.Join(words, " ")
}

// matches reports whether every word starts a word of the name, the fields or the file paths.
func (e *Entry) matches(words []string) bool {
	var text bytes.Buffer
	text.WriteString(e.Name + " ")
	writeJSON(&text, e.Fields)
	if e.Folder != nil {
		text.WriteString(" " + e.Folder.words)
	}
	tokens := splitWords(text.String())
	for _, w := range words {
		if !slices.ContainsFunc(tokens, func(t string) bool { return strings.HasPrefix(t, w) }) {
			return false
		}
	}
	return true
}

var reserved = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true}

func init() {
	for _, d := range "0123456789" {
		reserved["com"+string(d)], reserved["lpt"+string(d)] = true, true
	}
}

// safeName makes one part of a path usable on every system. Names come from the publisher.
func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if deceptive(r) || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, s)
	s = strings.TrimRight(s, ". ")
	for len(s) > 240 {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	base, _, _ := strings.Cut(strings.ToLower(s), ".")
	if s == "" || reserved[strings.TrimSpace(base)] {
		s = "_" + s
	}
	return s
}

func safePath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = safeName(s)
	}
	return path.Join(parts...)
}

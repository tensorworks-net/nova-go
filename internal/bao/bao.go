// Package bao encodes and verifies parts of a file against its BLAKE3 hash.
//
// The format is Bao's pre-order encoding with 1 KiB chunks in 16 KiB groups and
// no length header. A fully selected group carries no hashes of its own.
package bao

import (
	"encoding/binary"
	"errors"
	"io"
	"math/bits"

	"lukechampine.com/blake3/guts"
)

const (
	// Chunk is the smallest unit that can be selected.
	Chunk = 1024
	// Group is the largest unit without inner hashes.
	Group = 16 * Chunk
)

// ErrVerify reports data that does not match the expected hash.
var ErrVerify = errors.New("data does not match its BLAKE3 hash")

type hash = [8]uint32

func toBytes(h hash) (out [32]byte) {
	for i, w := range h {
		binary.LittleEndian.PutUint32(out[i*4:], w)
	}
	return
}

func fromBytes(b []byte) (h hash) {
	for i := range h {
		h[i] = binary.LittleEndian.Uint32(b[i*4:])
	}
	return
}

func finish(n guts.Node, root bool) hash {
	if root {
		n.Flags |= guts.FlagRoot
	}
	return guts.ChainingValue(n)
}

func parent(l, r hash, root bool) hash {
	return finish(guts.ParentNode(l, r, &guts.IV, 0), root)
}

// left is the size of the left part of a subtree: the largest power of two
// chunks that leaves something for the right.
func left(size uint64) uint64 {
	chunks := (size + Chunk - 1) / Chunk
	return Chunk << (bits.Len64(chunks-1) - 1)
}

// subtree hashes data that starts at a chunk boundary. Data of at most a group
// is hashed at once.
func subtree(data []byte, start uint64, root bool) hash {
	if len(data) <= Group {
		return finish(guts.CompressSlice(data, &guts.IV, start/Chunk, 0), root)
	}
	l := left(uint64(len(data)))
	return parent(subtree(data[:l], start, false), subtree(data[l:], start+l, false), root)
}

// Outboard holds the hashes of all groups of a file, enough to prove any part.
type Outboard struct {
	size   uint64
	levels [][]hash
}

// NewOutboard reads a file and keeps one hash for each group.
func NewOutboard(r io.Reader, size uint64) (*Outboard, error) {
	o := &Outboard{size: size}
	leaves := make([]hash, 0, (size+Group-1)/Group)
	buf := make([]byte, Group)
	for at := uint64(0); at < size; at += Group {
		n := min(size-at, Group)
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return nil, err
		}
		leaves = append(leaves, subtree(buf[:n], at, size <= Group))
	}
	o.levels = [][]hash{leaves}
	for level := leaves; len(level) > 1; {
		next := make([]hash, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			next = append(next, parent(level[i], level[i+1], len(level) == 2))
		}
		o.levels = append(o.levels, next)
		level = next
	}
	return o, nil
}

// Root is the hash of the file. The file must not be empty.
func (o *Outboard) Root() [32]byte { return toBytes(o.levels[len(o.levels)-1][0]) }

func (o *Outboard) node(start, size uint64) hash {
	level := 0
	if size > Group {
		level = bits.Len64((size+Group-1)/Group - 1)
	}
	return o.levels[level][start/Group>>level]
}

// Encode proves the chunks that contain start to start+n of a file.
func Encode(file io.ReaderAt, o *Outboard, start, n uint64) ([]byte, error) {
	first := start / Chunk * Chunk
	last := min((start+n+Chunk-1)/Chunk*Chunk, o.size)
	if n == 0 || start >= o.size || start+n > o.size {
		return nil, errors.New("range is outside of the file")
	}
	var out []byte
	var inner func(data []byte, at uint64) error
	inner = func(data []byte, at uint64) error {
		end := at + uint64(len(data))
		if at >= last || end <= first {
			return nil
		}
		if at >= first && end <= last {
			out = append(out, data...)
			return nil
		}
		l := left(uint64(len(data)))
		lh, rh := toBytes(subtree(data[:l], at, false)), toBytes(subtree(data[l:], at+l, false))
		out = append(append(out, lh[:]...), rh[:]...)
		if err := inner(data[:l], at); err != nil {
			return err
		}
		return inner(data[l:], at+l)
	}
	var outer func(at, size uint64) error
	outer = func(at, size uint64) error {
		if at >= last || at+size <= first {
			return nil
		}
		if size <= Group {
			data := make([]byte, size)
			if _, err := file.ReadAt(data, int64(at)); err != nil && err != io.EOF {
				return err
			}
			// A file that changed on disk must not be served with stale hashes.
			if subtree(data, at, size == o.size) != o.node(at, size) {
				return ErrVerify
			}
			return inner(data, at)
		}
		l := left(size)
		lh, rh := toBytes(o.node(at, l)), toBytes(o.node(at+l, size-l))
		out = append(append(out, lh[:]...), rh[:]...)
		if err := outer(at, l); err != nil {
			return err
		}
		return outer(at+l, size-l)
	}
	err := outer(0, o.size)
	return out, err
}

// Decode verifies an encoded part. start and n must select whole groups, except
// at the end of the file.
func Decode(encoded []byte, root [32]byte, size, start, n uint64) ([]byte, error) {
	if start%Group != 0 || n == 0 || start >= size || n > size-start || (start+n)%Group != 0 && start+n != size {
		return nil, errors.New("range does not select whole groups")
	}
	if uint64(len(encoded)) < n {
		return nil, ErrVerify
	}
	end := start + n
	out := make([]byte, 0, n)
	var walk func(at, size uint64, want hash, root bool) error
	walk = func(at, size uint64, want hash, root bool) error {
		if at >= end || at+size <= start {
			return nil
		}
		if size <= Group {
			if uint64(len(encoded)) < size {
				return ErrVerify
			}
			data := encoded[:size]
			encoded = encoded[size:]
			if subtree(data, at, root) != want {
				return ErrVerify
			}
			out = append(out, data...)
			return nil
		}
		if len(encoded) < 64 {
			return ErrVerify
		}
		l, r := fromBytes(encoded), fromBytes(encoded[32:])
		encoded = encoded[64:]
		if parent(l, r, root) != want {
			return ErrVerify
		}
		mid := left(size)
		if err := walk(at, mid, l, false); err != nil {
			return err
		}
		return walk(at+mid, size-mid, r, false)
	}
	if err := walk(0, size, fromBytes(root[:]), true); err != nil {
		return nil, err
	}
	if len(encoded) != 0 {
		return nil, ErrVerify
	}
	return out, nil
}

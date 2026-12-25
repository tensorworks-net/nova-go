package nova

import (
	"context"
	"encoding/binary"
	"fmt"
	"iter"
	"math"
	"slices"
	"time"
)

// Small objects travel together. Alone, each would cost a round trip, and records compress far better in company.
const (
	maxBatch    = 512 // hashes in a request
	batchDepth  = 4   // requests on the way at the same time
	absent      = math.MaxUint32
	gatherTime  = time.Second // a slow disk may need longer for all objects than the client waits
	smallFile   = 256 << 10   // larger ones gain little from company
	typicalSize = 1024        // records are smaller, tree nodes larger
	// How many bytes to ask for at once. It grows while replies come quickly.
	firstAmount = 256 << 10
	maxAmount   = 4 << 20
)

// wanted is an object to read, and about how large it is.
type wanted struct {
	hash Hash
	size uint64
}

func records(items []item) []wanted {
	out := make([]wanted, len(items))
	for i, it := range items {
		out[i] = wanted{it.manifest, typicalSize}
	}
	return out
}

// objects reads whole objects in this order, many at a time if that saves round trips.
func objects(ctx context.Context, src source, list []wanted) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		for len(list) > 0 {
			got, n := src.ahead(ctx, list)
			for _, w := range list[:n] {
				data, ok := got[w.hash]
				var err error
				if !ok {
					data, err = src.object(ctx, w.hash)
				}
				if !yield(data, err) || err != nil {
					return
				}
			}
			list = list[n:]
		}
	}
}

func (f *fetcher) ahead(ctx context.Context, list []wanted) (map[Hash][]byte, int) {
	f.mu.Lock()
	amount := f.amount
	f.mu.Unlock()
	n, total := 0, uint64(0)
	for n < min(len(list), batchDepth*maxBatch) && (n == 0 || total+list[n].size <= amount) {
		total += list[n].size
		n++
	}
	if n < 2 {
		return nil, n
	}
	got := map[Hash][]byte{}
	rest := slices.Clone(list[:n])
	begun := time.Now()
	for _, p := range f.peers() {
		before := len(rest)
		_ = f.gather(ctx, p, rest, got) // others may do better
		rest = slices.DeleteFunc(rest, func(w wanted) bool { return got[w.hash] != nil })
		if 2*len(rest) <= before {
			f.prefer(p) // it probably has the next ones too
		}
		if len(rest) == 0 || ctx.Err() != nil {
			break
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if took := time.Since(begun); took < time.Second {
		f.amount = min(2*amount, maxAmount)
	} else if took > 4*time.Second {
		f.amount = max(amount/2, firstAmount/2)
	}
	return got, n
}

// gather takes what a peer has of these objects, and asks again for those that did not fit into its replies.
func (f *fetcher) gather(ctx context.Context, p peer, list []wanted, got map[Hash][]byte) error {
	for len(list) > 0 {
		var batches [][]Hash
		size := uint64(0)
		for _, w := range list {
			last := len(batches) - 1
			if last < 0 || len(batches[last]) == maxBatch || size+4+w.size > maxEncoded {
				if len(batches) == batchDepth {
					break
				}
				batches, size = append(batches, nil), 0
				last++
			}
			batches[last] = append(batches[last], w.hash)
			size += 4 + w.size
		}
		requests := make([][]byte, len(batches))
		for i, b := range batches {
			requests[i] = header(Hash{}, requestBatch, uint64(len(b)*32))
			for _, h := range b {
				requests[i] = append(requests[i], h[:]...)
			}
		}
		replies, err := f.client.call(ctx, p, f.key, maxEncoded, requests...)
		if err != nil {
			return err
		}
		settled := map[Hash]bool{}
		for i, b := range batches {
			found, err := openBatch(replies[i], b)
			if err != nil {
				return err
			}
			for j, data := range found {
				settled[b[j]] = true
				if data != nil {
					got[b[j]] = data
				}
			}
		}
		if len(settled) == 0 {
			return errMissing
		}
		list = slices.DeleteFunc(slices.Clone(list), func(w wanted) bool { return settled[w.hash] })
	}
	return nil
}

// openBatch returns the objects of a reply, with nil for those that the peer does not have. The others did not fit.
func openBatch(reply []byte, hashes []Hash) ([][]byte, error) {
	var out [][]byte
	for len(reply) > 0 {
		if len(reply) < 4 || len(out) == len(hashes) {
			return nil, fmt.Errorf("%w: malformed batch", ErrInvalid)
		}
		size := binary.BigEndian.Uint32(reply)
		reply = reply[4:]
		if size == absent {
			out = append(out, nil)
			continue
		}
		if size > rangeSize || int(size) > len(reply) || Sum(reply[:size]) != hashes[len(out)] {
			return nil, fmt.Errorf("%w: false object in a batch", ErrInvalid)
		}
		out = append(out, reply[:size:size])
		reply = reply[size:]
	}
	return out, nil
}

// batch answers with the objects that are here, in the order of their hashes, until the reply is full.
func (s *Server) batch(t *share, hashes []byte) []byte {
	if t == nil {
		return nil
	}
	var reply []byte
	begun := time.Now()
	for h := range slices.Chunk(hashes, 32) {
		data, err := storeSource{t.Store}.object(s.ctx, Hash(h))
		if len(reply) > 0 && (len(reply)+4+len(data) > maxEncoded || time.Since(begun) > gatherTime) {
			break
		}
		size := uint32(len(data))
		if err != nil {
			size = absent
		}
		reply = append(binary.BigEndian.AppendUint32(reply, size), data...)
	}
	return reply
}

package nova

import (
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
)

// A client names the codecs that it can unpack and its pace in every request.
// The server picks a codec or none for each reply. Codec n is bit n-1.
const (
	codecNone      = 0
	codecZstd      = 1
	codecsAccepted = 1 << (codecZstd - 1)
)

var unpacker = sync.OnceValue(func() *zstd.Decoder {
	d, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(8+maxEncoded), zstd.WithDecodeAllCapLimit(true))
	if err != nil {
		panic(err) // wrong options
	}
	return d
})

// unpack returns at most limit bytes, whatever a peer claims. They still have to be verified.
func unpack(codec byte, data []byte, limit int) ([]byte, error) {
	if codec != codecZstd {
		return nil, fmt.Errorf("%w: unknown codec %d", ErrInvalid, codec)
	}
	var h zstd.Header
	if err := h.Decode(data); err != nil {
		return nil, fmt.Errorf("%w: compressed reply: %w", ErrInvalid, err)
	}
	if !h.HasFCS || h.FrameContentSize > uint64(limit) {
		return nil, fmt.Errorf("%w: compressed reply is too long", ErrInvalid)
	}
	out, err := unpacker().DecodeAll(data, make([]byte, 0, h.FrameContentSize))
	if err != nil {
		return nil, fmt.Errorf("%w: compressed reply: %w", ErrInvalid, err)
	}
	return out, nil
}

// level is a level of zstd. Higher ones take several times as long and save another percent or two.
type level struct {
	encoder     func() *zstd.Encoder
	time, saves float64 // relative to the first one
}

var levels = []level{{newEncoder(zstd.SpeedDefault), 1, 1}, {newEncoder(zstd.SpeedFastest), 0.6, 0.95}}

func newEncoder(l zstd.EncoderLevel) func() *zstd.Encoder {
	return sync.OnceValue(func() *zstd.Encoder {
		// Replies are smaller than the window, and verified with BLAKE3 anyway.
		e, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(l), zstd.WithWindowSize(2<<20), zstd.WithEncoderCRC(false))
		if err != nil {
			panic(err) // wrong options
		}
		return e
	})
}

const (
	packTime     = 1 / 120e6 // seconds per byte, until measured
	unpackTime   = 1 / 500e6
	hopedSaving  = 0.5     // what unknown contents may save
	leastPacked  = 1024    // shorter replies fit into one packet either way
	leastTimed   = 1 << 16 // smaller payloads say more about distance than about pace
	retryPacking = 16      // look again after this many replies went out as they were
)

func learn(known *float64, seen float64) { *known += 0.3 * (seen - *known) }

// taker is the client's side of a connection: how much time a byte less would save.
type taker struct{ wire, unpack float64 } // seconds per byte, and zero for an unknown wire

func (t *taker) received(size int, took time.Duration) {
	if size < leastTimed {
		return
	}
	seen := took.Seconds() / float64(size)
	if t.wire == 0 {
		t.wire = seen
	}
	learn(&t.wire, seen)
}

func (t *taker) unpacked(size int, took time.Duration) {
	if size >= leastTimed {
		learn(&t.unpack, took.Seconds()/float64(size))
	}
}

// pace is what the next request names: p for 1000 * 2^(p/8) bytes per second, or zero if unknown.
// Time for unpacking counts against the line, at contents that shrink to half.
func (t *taker) pace() byte {
	if t.wire == 0 {
		return 0
	}
	worth := max(t.wire-t.unpack/hopedSaving, 1e-15)
	return byte(min(max(math.Round(8*math.Log2(1e-3/worth)), 1), 255))
}

// chooser is the server's side: whether compressing a reply brings it to the client sooner. It learns how fast this
// device compresses and how much the file at hand gains.
type chooser struct {
	time, saving float64
	of           Hash
	skipped      int
}

// choose returns the level to try on a reply with this many bytes of a file, or nil.
func (c *chooser) choose(of Hash, size int, pace byte) *level {
	if size < leastPacked {
		return nil
	}
	if of != c.of {
		c.of, c.saving = of, max(c.saving, hopedSaving)
	}
	wire := 1e-6 // lines are slow until known
	if pace > 0 {
		wire = 1e-3 / math.Exp2(float64(pace)/8)
	}
	best := func(saving float64) (found *level) {
		most := 0.0
		for i, l := range levels {
			if gain := saving*l.saves*wire - c.time*l.time; gain > most {
				found, most = &levels[i], gain
			}
		}
		return
	}
	l := best(c.saving)
	if l == nil && c.skipped >= retryPacking {
		l = best(hopedSaving)
	}
	if l == nil {
		c.skipped++
	} else {
		c.skipped = 0
	}
	return l
}

// packed learns from a reply that a level packed. It reports whether the result is worth unpacking.
func (c *chooser) packed(l *level, size, packed int, took time.Duration) bool {
	saving := max(0, 1-float64(packed)/float64(size))
	learn(&c.time, took.Seconds()/float64(size)/l.time)
	c.saving = (c.saving + saving/l.saves) / 2
	return saving > 1.0/64
}

func (c *chooser) pack(of Hash, reply []byte, pace byte) (codec byte, payload []byte) {
	l := c.choose(of, len(reply), pace)
	if l == nil {
		return codecNone, reply
	}
	begun := time.Now()
	packed := l.encoder().EncodeAll(reply, make([]byte, 0, len(reply)))
	if !c.packed(l, len(reply), len(packed), time.Since(begun)) {
		return codecNone, reply
	}
	return codecZstd, packed
}

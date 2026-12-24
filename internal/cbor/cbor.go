// Package cbor implements the strict DAG-CBOR subset used by Nova.
//
// Decoded integers are int64, or uint64 above the int64 range. Decoding accepts
// only the one canonical encoding of a value, so equal values have equal hashes.
package cbor

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"unicode/utf8"
)

const maxDepth = 32

// MaxObject is the size limit of catalog objects.
const MaxObject = 65536

// ErrInvalid reports malformed or noncanonical data.
var ErrInvalid = errors.New("invalid or noncanonical DAG-CBOR")

// Less orders map keys by encoded length, then bytewise.
func Less(a, b string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}

func head(out []byte, major byte, n uint64) []byte {
	major <<= 5
	switch {
	case n < 24:
		return append(out, major|byte(n))
	case n <= math.MaxUint8:
		return append(out, major|24, byte(n))
	case n <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(out, major|25), uint16(n))
	case n <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(out, major|26), uint32(n))
	default:
		return binary.BigEndian.AppendUint64(append(out, major|27), n)
	}
}

// Marshal encodes nil, booleans, integers, finite floats, strings, byte slices,
// and slices and maps of them.
func Marshal(v any) ([]byte, error) { return appendValue(nil, v, 0) }

func appendInt(out []byte, n int64) []byte {
	if n < 0 {
		return head(out, 1, uint64(-(n + 1)))
	}
	return head(out, 0, uint64(n))
}

func appendValue(out []byte, v any, depth int) ([]byte, error) {
	var err error
	switch v := v.(type) {
	case nil:
		return append(out, 0xf6), nil
	case bool:
		if v {
			return append(out, 0xf5), nil
		}
		return append(out, 0xf4), nil
	case int:
		return appendInt(out, int64(v)), nil
	case int8:
		return appendInt(out, int64(v)), nil
	case int16:
		return appendInt(out, int64(v)), nil
	case int32:
		return appendInt(out, int64(v)), nil
	case int64:
		return appendInt(out, v), nil
	case uint:
		return head(out, 0, uint64(v)), nil
	case uint8:
		return head(out, 0, uint64(v)), nil
	case uint16:
		return head(out, 0, uint64(v)), nil
	case uint32:
		return head(out, 0, uint64(v)), nil
	case uint64:
		return head(out, 0, v), nil
	case float32:
		return appendValue(out, float64(v), depth)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("numbers must be finite")
		}
		return binary.BigEndian.AppendUint64(append(out, 0xfb), math.Float64bits(v)), nil
	case string:
		if !utf8.ValidString(v) {
			return nil, errors.New("text must be valid UTF-8")
		}
		return append(head(out, 3, uint64(len(v))), v...), nil
	case []byte:
		return append(head(out, 2, uint64(len(v))), v...), nil
	case []string:
		if depth >= maxDepth {
			return nil, errors.New("values are nested too deeply")
		}
		out = head(out, 4, uint64(len(v)))
		for _, item := range v {
			if out, err = appendValue(out, item, depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case []any:
		if depth >= maxDepth {
			return nil, errors.New("values are nested too deeply")
		}
		out = head(out, 4, uint64(len(v)))
		for _, item := range v {
			if out, err = appendValue(out, item, depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case map[string]any:
		if depth >= maxDepth {
			return nil, errors.New("values are nested too deeply")
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return Less(keys[i], keys[j]) })
		out = head(out, 5, uint64(len(v)))
		for _, k := range keys {
			if out, err = appendValue(out, k, depth+1); err != nil {
				return nil, err
			}
			if out, err = appendValue(out, v[k], depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("values of type %T are not supported", v)
}

// Unmarshal decodes one catalog object of at most MaxObject bytes.
func Unmarshal(data []byte) (any, error) { return UnmarshalLimit(data, MaxObject) }

// UnmarshalLimit is Unmarshal with another size limit.
func UnmarshalLimit(data []byte, limit int) (any, error) {
	if len(data) > limit {
		return nil, fmt.Errorf("%w: %d bytes exceed the limit", ErrInvalid, len(data))
	}
	d := decoder{data}
	v, err := d.value(0)
	if err != nil {
		return nil, err
	}
	if len(d.b) != 0 {
		return nil, fmt.Errorf("%w: trailing bytes", ErrInvalid)
	}
	return v, nil
}

type decoder struct{ b []byte }

func (d *decoder) take(n uint64) ([]byte, error) {
	if n > uint64(len(d.b)) {
		return nil, fmt.Errorf("%w: truncated", ErrInvalid)
	}
	out := d.b[:n]
	d.b = d.b[n:]
	return out, nil
}

func (d *decoder) head() (major, info byte, n uint64, err error) {
	b, err := d.take(1)
	if err != nil {
		return 0, 0, 0, err
	}
	major, info = b[0]>>5, b[0]&31
	if info < 24 {
		return major, info, uint64(info), nil
	}
	if info > 27 {
		return 0, 0, 0, fmt.Errorf("%w: indefinite length", ErrInvalid)
	}
	size := 1 << (info - 24)
	raw, err := d.take(uint64(size))
	if err != nil {
		return 0, 0, 0, err
	}
	for _, x := range raw {
		n = n<<8 | uint64(x)
	}
	if major != 7 {
		least := [...]uint64{24, 1 << 8, 1 << 16, 1 << 32}[info-24]
		if n < least {
			return 0, 0, 0, fmt.Errorf("%w: integer is not in its shortest form", ErrInvalid)
		}
	}
	return major, info, n, nil
}

func (d *decoder) text(n uint64) (string, error) {
	b, err := d.take(n)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", fmt.Errorf("%w: text is not UTF-8", ErrInvalid)
	}
	return string(b), nil
}

func (d *decoder) value(depth int) (any, error) {
	major, info, n, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if n > math.MaxInt64 {
			return n, nil
		}
		return int64(n), nil
	case 1:
		if n > math.MaxInt64 {
			return nil, fmt.Errorf("%w: integer out of range", ErrInvalid)
		}
		return -int64(n) - 1, nil
	case 2:
		b, err := d.take(n)
		return append([]byte{}, b...), err
	case 3:
		return d.text(n)
	case 4:
		if depth >= maxDepth || n > uint64(len(d.b)) {
			return nil, fmt.Errorf("%w: bad list", ErrInvalid)
		}
		list := make([]any, 0, n)
		for range n {
			v, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		return list, nil
	case 5:
		if depth >= maxDepth || n > uint64(len(d.b))/2 {
			return nil, fmt.Errorf("%w: bad map", ErrInvalid)
		}
		m := make(map[string]any, n)
		last := ""
		for i := range n {
			major, _, size, err := d.head()
			if err != nil {
				return nil, err
			}
			if major != 3 {
				return nil, fmt.Errorf("%w: map key is not text", ErrInvalid)
			}
			k, err := d.text(size)
			if err != nil {
				return nil, err
			}
			if i > 0 && !Less(last, k) {
				return nil, fmt.Errorf("%w: map keys are unsorted or repeated", ErrInvalid)
			}
			last = k
			if m[k], err = d.value(depth + 1); err != nil {
				return nil, err
			}
		}
		return m, nil
	case 7:
		switch info {
		case 20, 21:
			return info == 21, nil
		case 22:
			return nil, nil
		case 27:
			f := math.Float64frombits(n)
			if !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: unsupported type", ErrInvalid)
}

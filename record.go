package nova

import "fmt"

// record reads the fields of a decoded map and rejects missing, mistyped and unknown ones.
type record struct {
	kind string
	m    map[string]any
	seen int
	err  error
}

func newRecord(kind string, v any) *record {
	m, ok := v.(map[string]any)
	r := &record{kind: kind, m: m}
	if !ok {
		r.err = fmt.Errorf("%w: %s is not a map", ErrInvalid, kind)
	}
	return r
}

func (r *record) fail(name string) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: bad field %q in %s", ErrInvalid, name, r.kind)
	}
}

func (r *record) has(name string) bool { _, ok := r.m[name]; return ok }

func (r *record) any(name string) any {
	v, ok := r.m[name]
	if !ok {
		r.fail(name)
	}
	r.seen++
	return v
}

func get[T any](r *record, name string) T {
	v, ok := r.any(name).(T)
	if !ok {
		r.fail(name)
	}
	return v
}

func (r *record) text(name string) string  { return get[string](r, name) }
func (r *record) bytes(name string) []byte { return get[[]byte](r, name) }
func (r *record) list(name string) []any   { return get[[]any](r, name) }
func (r *record) bool(name string) bool    { return get[bool](r, name) }

func (r *record) uint(name string) uint64 {
	switch v := r.any(name).(type) {
	case int64:
		if v >= 0 {
			return uint64(v)
		}
	case uint64:
		return v
	}
	r.fail(name)
	return 0
}

func (r *record) hash(name string) (h Hash) {
	if b := r.bytes(name); len(b) == 32 {
		return Hash(b)
	}
	r.fail(name)
	return
}

func (r *record) nullable(name string) *Hash {
	if v, ok := r.m[name]; ok && v == nil {
		r.seen++
		return nil
	}
	h := r.hash(name)
	return &h
}

func (r *record) optional(name string) *Hash {
	if !r.has(name) {
		return nil
	}
	h := r.hash(name)
	return &h
}

func (r *record) done() error {
	if r.err == nil && r.seen != len(r.m) {
		r.err = fmt.Errorf("%w: unknown field in %s", ErrInvalid, r.kind)
	}
	return r.err
}

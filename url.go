package nova

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	indexScheme   = "nova:index:"
	versionScheme = "nova:version:"
	entryPath     = "/entry/"
)

// URL is the address of an index, of an entry across all versions, or of an
// entry in one signed version. Exactly one of Index and Version is set.
type URL struct {
	Index   Hash
	Version Hash
	Entry   uint64 // zero for a whole index
}

func (u URL) String() string {
	s := indexScheme + u.Index.String()
	if !u.Version.IsZero() {
		s = versionScheme + u.Version.String()
	}
	if u.Entry != 0 {
		s += entryPath + strconv.FormatUint(u.Entry, 10)
	}
	return s
}

// ParseURL reads a nova: address.
func ParseURL(s string) (URL, error) {
	bad := fmt.Errorf("%w: not a Nova URL", ErrInvalid)
	s = strings.TrimSpace(s)
	rest, version := strings.CutPrefix(s, versionScheme)
	if !version {
		var ok bool
		if rest, ok = strings.CutPrefix(s, indexScheme); !ok {
			return URL{}, bad
		}
	}
	id, number, hasEntry := strings.Cut(rest, entryPath)
	hash, err := ParseHash(id)
	if err != nil {
		return URL{}, bad
	}
	var u URL
	if hasEntry {
		u.Entry, err = strconv.ParseUint(number, 10, 64)
		if err != nil || u.Entry == 0 || u.Entry > math.MaxInt64 || strconv.FormatUint(u.Entry, 10) != number {
			return URL{}, bad
		}
	} else if version {
		return URL{}, bad // a bare version names an RDF graph, not an entry
	}
	if version {
		u.Version = hash
	} else {
		u.Index = hash
	}
	return u, nil
}

package nova

import (
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tensorworks-net/nova-go/internal/cbor"
)

// FieldType is the type of a declared metadata field.
type FieldType string

// The field types of an index.
const (
	Text      FieldType = "text"
	Keyword   FieldType = "keyword"
	Integer   FieldType = "integer"
	Unsigned  FieldType = "unsigned"
	Number    FieldType = "number"
	Boolean   FieldType = "boolean"
	Date      FieldType = "date"
	Timestamp FieldType = "timestamp"
	Reference FieldType = "reference"
)

// Property maps a field to an RDF property, so that it can be searched across indexes.
type Property struct {
	IRI   string
	Label string
	// Required fields need a value, and Single ones have at most one.
	Required, Single bool
	// Allowed lists the permitted values of a text or reference field. Empty allows all.
	Allowed []string
}

// Semantics describes what the fields of an index mean.
type Semantics struct {
	// Class is an additional RDF type of every entry.
	Class      string
	Properties map[string]Property
	// About holds statements about the index itself, by property.
	About map[string]any
	// Source is the version from which the vocabulary was imported.
	Source string
}

// Config holds the settings that are published with an index.
type Config struct {
	Schema    map[string]FieldType
	Semantics Semantics
	// Depth is the least depth of the trees, 0 to 6.
	Depth int
}

func (c Config) encode() ([]byte, error) {
	schema, properties := map[string]any{}, map[string]any{}
	for k, t := range c.Schema {
		schema[k] = string(t)
	}
	for k, p := range c.Semantics.Properties {
		m := map[string]any{"iri": p.IRI, "required": p.Required, "single": p.Single, "allowed": append([]string{}, p.Allowed...)}
		if p.Label != "" {
			m["label"] = p.Label
		}
		properties[k] = m
	}
	about := c.Semantics.About
	if about == nil {
		about = map[string]any{}
	}
	var source any
	if c.Semantics.Source != "" {
		source = c.Semantics.Source
	}
	return cbor.Marshal(map[string]any{"schema": schema, "depth": c.Depth, "semantics": map[string]any{
		"class": c.Semantics.Class, "properties": properties, "about": about, "source": source,
	}})
}

func decodeConfig(data []byte) (Config, error) {
	r, err := decodeObject("configuration", data)
	if err != nil {
		return Config{}, err
	}
	depth := r.uint("depth")
	c := Config{Schema: map[string]FieldType{}, Depth: int(min(depth, 99))}
	for k, v := range get[map[string]any](r, "schema") {
		t, _ := v.(string)
		c.Schema[k] = FieldType(t)
	}
	s := newRecord("semantics", r.any("semantics"))
	c.Semantics = Semantics{Class: s.text("class"), About: get[map[string]any](s, "about"), Properties: map[string]Property{}}
	if v := s.any("source"); v != nil {
		text, ok := v.(string)
		if !ok {
			s.fail("source")
		}
		c.Semantics.Source = text
	}
	for k, v := range get[map[string]any](s, "properties") {
		p := newRecord("property", v)
		out := Property{IRI: p.text("iri"), Required: p.bool("required"), Single: p.bool("single")}
		if p.has("label") {
			out.Label = p.text("label")
		}
		for _, a := range p.list("allowed") {
			text, ok := a.(string)
			if !ok {
				p.fail("allowed")
			}
			out.Allowed = append(out.Allowed, text)
		}
		if err := p.done(); err != nil {
			return c, err
		}
		c.Semantics.Properties[k] = out
	}
	if err := s.done(); err != nil {
		return c, err
	}
	if err := r.done(); err != nil {
		return c, err
	}
	return c, c.Validate()
}

var prefixes = map[string]string{
	"dct": "http://purl.org/dc/terms/", "schema": "https://schema.org/", "dcat": "http://www.w3.org/ns/dcat#",
	"skos": "http://www.w3.org/2004/02/skos/core#", "rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
	"rdfs": "http://www.w3.org/2000/01/rdf-schema#", "xsd": "http://www.w3.org/2001/XMLSchema#", "sh": "http://www.w3.org/ns/shacl#",
}

// ExpandIRI replaces a known prefix, such as dct: or schema:, by its full address.
func ExpandIRI(term string) string {
	if prefix, name, ok := strings.Cut(term, ":"); ok && prefixes[prefix] != "" {
		return prefixes[prefix] + name
	}
	return term
}

var iriPattern = regexp.MustCompile("^[A-Za-z][A-Za-z0-9+.-]*:[^\\s<>\"{}|\\\\^`]*$")

func isIRI(s string) bool {
	if len(s) > 4096 || hasDeceptive(s) || !iriPattern.MatchString(s) {
		return false
	}
	_, err := url.Parse(s)
	return err == nil
}

// Validate checks the settings.
func (c Config) Validate() error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
	}
	if c.Depth < 0 || c.Depth > 6 || len(c.Schema) > 128 {
		return fail("use a depth of 0 to 6 and up to 128 fields")
	}
	for name, t := range c.Schema {
		if name == "" || len(name) > 128 || slices.Contains([]string{"id", "name", "size", "added_at"}, name) {
			return fail("%q cannot be a field name", name)
		}
		if !slices.Contains([]FieldType{Text, Keyword, Integer, Unsigned, Number, Boolean, Date, Timestamp, Reference}, t) {
			return fail("unknown field type %q", t)
		}
	}
	s := c.Semantics
	if s.Class != "" && !isIRI(ExpandIRI(s.Class)) {
		return fail("the class is not an IRI")
	}
	if s.Source != "" {
		if _, err := ParseHash(s.Source); err != nil {
			return fail("the vocabulary source is not a version")
		}
	}
	seen := map[string]bool{}
	for name, p := range s.Properties {
		t, declared := c.Schema[name]
		iri := ExpandIRI(p.IRI)
		if !declared || name == "" || name[0] == '@' || strings.ContainsAny(name, " \t\n.:\"<>=") || hasDeceptive(name) {
			return fail("property %q needs a declared field with a simple name", name)
		}
		if !isIRI(iri) || seen[iri] {
			return fail("property %q needs its own IRI", name)
		}
		seen[iri] = true
		if len(p.Label) > 256 || hasDeceptive(p.Label) {
			return fail("the label of %q is not a short line of text", name)
		}
		if len(p.Allowed) > 0 && (t != Text && t != Keyword && t != Reference || t == Reference && slices.ContainsFunc(p.Allowed, func(v string) bool { return !isIRI(v) })) {
			return fail("property %q cannot have these allowed values", name)
		}
	}
	for name, v := range s.About {
		if !isIRI(ExpandIRI(name)) {
			return fail("%q is not an IRI", name)
		}
		for _, v := range values(v) {
			if m, ok := v.(map[string]any); ok {
				id, _ := m["@id"].(string)
				if len(m) == 1 && isIRI(id) {
					continue
				}
			} else if _, list := v.([]any); !list {
				continue
			}
			return fail("statement %q needs a literal or an @id reference", name)
		}
	}
	data, err := c.encode()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if len(data) > cbor.MaxObject {
		return fail("the index settings exceed 64 KiB")
	}
	return nil
}

func values(v any) []any {
	switch v := v.(type) {
	case nil:
		return nil
	case []any:
		return v
	}
	return []any{v}
}

// metadata finds the values of a field by its exact name or a dotted path.
func metadata(fields map[string]any, key string) []any {
	key = strings.TrimPrefix(key, "fields.")
	if v, ok := fields[key]; ok {
		return descend(v, "", nil)
	}
	if first, rest, ok := strings.Cut(key, "."); ok {
		if v, ok := fields[first]; ok {
			return descend(v, rest, nil)
		}
	}
	return nil
}

func descend(v any, path string, out []any) []any {
	switch v := v.(type) {
	case nil:
		return out
	case []any:
		for _, item := range v {
			out = descend(item, path, out)
		}
		return out
	case map[string]any:
		if path == "" {
			return append(out, v)
		}
		if next, ok := v[path]; ok {
			return descend(next, "", out)
		}
		first, rest, _ := strings.Cut(path, ".")
		return descend(v[first], rest, out)
	}
	if path == "" {
		out = append(out, v)
	}
	return out
}

func (t FieldType) accepts(v any) bool {
	s, text := v.(string)
	switch t {
	case Text, Keyword:
		return text
	case Reference:
		return text && isIRI(s)
	case Boolean:
		_, ok := v.(bool)
		return ok
	case Date:
		d, err := time.Parse(time.DateOnly, s)
		return text && err == nil && d.Format(time.DateOnly) == s
	case Timestamp:
		_, err := time.Parse(time.RFC3339, s)
		return text && err == nil
	}
	i, integer := v.(int64)
	_, large := v.(uint64)
	f, float := v.(float64)
	switch t {
	case Integer:
		return integer
	case Unsigned:
		return integer && i >= 0 || large
	case Number:
		return integer || large || float && !math.IsNaN(f)
	}
	return false
}

// check tests the fields of an entry against the schema and the property rules.
func (c Config) check(fields map[string]any) error {
	for name, t := range c.Schema {
		for _, v := range metadata(fields, name) {
			if !t.accepts(v) {
				return fmt.Errorf("%w: field %q is not of type %s", ErrInvalid, name, t)
			}
		}
	}
	for name, p := range c.Semantics.Properties {
		list := values(fields[name])
		if p.Required && len(list) == 0 || p.Single && len(list) > 1 {
			return fmt.Errorf("%w: field %q has the wrong number of values", ErrInvalid, name)
		}
		for _, v := range list {
			switch v := v.(type) {
			case nil, []any, map[string]any:
				return fmt.Errorf("%w: field %q must hold simple values", ErrInvalid, name)
			case string:
				if len(p.Allowed) == 0 || slices.Contains(p.Allowed, v) {
					continue
				}
			default:
				if len(p.Allowed) == 0 {
					continue
				}
			}
			return fmt.Errorf("%w: field %q must be one of its allowed values", ErrInvalid, name)
		}
	}
	return nil
}

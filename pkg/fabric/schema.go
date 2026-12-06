package fabric

import (
	"fmt"
	"sort"
	"strings"
)

// fieldSchema is the declared shape of one field.
type fieldSchema struct {
	T      Type
	Fields map[string]*fieldSchema // for objects
}

type rootSchema struct {
	fields map[string]*fieldSchema
	// closed roots reject fields they do not declare, which is what catches
	// typos. A root is closed as soon as an author declares a fact_schema for
	// it (unless the block says `open true`).
	closed bool
	scalar *Type // a root that is itself a value, such as action or tenant
}

// SchemaSet holds the declared shape of the data conditions read.
type SchemaSet struct {
	roots map[string]*rootSchema
}

// builtinSchemas describes what every request provides.
func builtinSchemas() *SchemaSet {
	f := func(t Type) *fieldSchema { return &fieldSchema{T: t} }
	str, num := tString, tNumber
	s := &SchemaSet{roots: map[string]*rootSchema{
		"subject": {fields: map[string]*fieldSchema{
			"id": f(str), "type": f(str), "roles": f(listOf(TString)),
		}},
		"resource": {fields: map[string]*fieldSchema{
			"id": f(str), "type": f(str), "key": f(str),
		}},
		"env": {fields: map[string]*fieldSchema{
			"time": f(tTime), "date": f(str), "hour": f(num), "minute_of_day": f(num), "weekday": f(str),
		}},
		"action": {scalar: &str},
		"tenant": {scalar: &str},
	}}
	return s
}

// declare merges a user fact_schema into the set.
func (s *SchemaSet) declare(root string, fields map[string]*fieldSchema, open bool) {
	r := s.roots[root]
	if r == nil {
		r = &rootSchema{fields: map[string]*fieldSchema{}}
		s.roots[root] = r
	}
	for k, v := range fields {
		r.fields[k] = v
	}
	r.closed = !open
}

// pathStatus is how a path relates to the schema.
type pathStatus int

const (
	pathTyped   pathStatus = iota // the schema declares it
	pathUntyped                   // the root has no schema, or the path is below an untyped object
	pathUnknown                   // the root is closed and does not declare it
)

// typeOf returns the declared type of a dotted path.
func (s *SchemaSet) typeOf(path string) (Type, pathStatus) {
	parts := strings.Split(path, ".")
	r := s.roots[parts[0]]
	if r == nil {
		return tAny, pathUntyped
	}
	if r.scalar != nil {
		if len(parts) == 1 {
			return *r.scalar, pathTyped
		}
		return tAny, pathUnknown
	}
	if len(parts) == 1 {
		return tObject, pathTyped
	}
	fs := r.fields[parts[1]]
	if fs == nil {
		if r.closed {
			return tAny, pathUnknown
		}
		return tAny, pathUntyped
	}
	for _, p := range parts[2:] {
		if fs.T.Kind != TObject || fs.Fields == nil {
			return tAny, pathUntyped // an undeclared object: its insides are untyped
		}
		next := fs.Fields[p]
		if next == nil {
			return tAny, pathUnknown
		}
		fs = next
	}
	return fs.T, pathTyped
}

// fieldAt returns the declared schema of a dotted path, or nil.
func (s *SchemaSet) fieldAt(path string) *fieldSchema {
	parts := strings.Split(path, ".")
	r := s.roots[parts[0]]
	if r == nil || r.scalar != nil || len(parts) < 2 {
		return nil
	}
	fs := r.fields[parts[1]]
	for _, p := range parts[2:] {
		if fs == nil || fs.T.Kind != TObject || fs.Fields == nil {
			return nil
		}
		fs = fs.Fields[p]
	}
	return fs
}

// suggest names the declared field closest to a mistyped path.
func (s *SchemaSet) suggest(path string) string {
	parts := strings.Split(path, ".")
	r := s.roots[parts[0]]
	if r == nil || len(parts) < 2 {
		return ""
	}
	var names []string
	for n := range r.fields {
		names = append(names, n)
	}
	sort.Strings(names)
	best, bestD := "", 3
	for _, n := range names {
		if d := editDistance(parts[1], n); d < bestD {
			best, bestD = n, d
		}
	}
	if best == "" {
		return ""
	}
	return parts[0] + "." + best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// parseFactSchema reads a `fact_schema "root" { field type ... }` block.
func parseFactSchema(b typedBlock) (map[string]*fieldSchema, bool, error) {
	open := boolean(b.Body, "open", false)
	fields, err := parseFields(b.Body, map[string]bool{"open": true})
	return fields, open, err
}

func parseFields(body map[string]any, skip map[string]bool) (map[string]*fieldSchema, error) {
	out := map[string]*fieldSchema{}
	for name, v := range body {
		if skip[name] {
			continue
		}
		if m := bodyMap(v); m != nil {
			// `list true` makes the block describe the elements of a list of
			// objects rather than one object.
			isList := boolean(m, "list", false)
			inner, err := parseFields(m, map[string]bool{"list": true})
			if err != nil {
				return nil, err
			}
			if isList {
				out[name] = &fieldSchema{T: listOf(TObject), Fields: inner}
				continue
			}
			out[name] = &fieldSchema{T: tObject, Fields: inner}
			continue
		}
		s, ok := asString(v)
		if !ok {
			return nil, fmt.Errorf("field %q: expected a type name", name)
		}
		t, ok := parseType(s)
		if !ok {
			return nil, fmt.Errorf("field %q has unknown type %q (use string, number, bool, time, duration, object, any, string_list, number_list)", name, s)
		}
		out[name] = &fieldSchema{T: t}
	}
	return out, nil
}

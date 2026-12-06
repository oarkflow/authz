package fabric

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/bcl"
)

// This file reads BCL documents. A document is compiled by the bcl package into
// a normalized tree of maps and slices; the helpers here turn that tree into
// typed values with useful error messages. Nothing here touches any other
// serialization format.

// compileBCL compiles one BCL source with the options this package relies on.
//
// ctx is the caller-supplied input map: BCL reads it through context("name"),
// context.int("name"), context.bool("name") and ${context.name} placeholders.
func compileBCL(name string, src []byte, baseDir string, ctx map[string]any) (*bcl.Normalized, error) {
	n, err := bcl.CompileBytes(src, &bcl.Options{
		AllowEnv:       false,
		Context:        ctx,
		ResolveImports: baseDir != "",
		BaseDir:        baseDir,
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return n, nil
}

// typedBlock is a named block: `type "id" { body }`.
type typedBlock struct {
	Type string
	ID   string
	Body map[string]any
}

func topBlocks(n *bcl.Normalized) []typedBlock {
	var out []typedBlock
	for _, b := range n.Blocks {
		out = append(out, blockFromMap(b))
	}
	return out
}

func blockFromMap(m map[string]any) typedBlock {
	tb := typedBlock{}
	tb.Type, _ = m["type"].(string)
	tb.ID, _ = m["id"].(string)
	if body, ok := m["body"].(map[string]any); ok {
		tb.Body = body
	} else {
		tb.Body = map[string]any{}
	}
	return tb
}

// nested returns the child blocks stored under key. A key may hold one block
// or a list of them; anonymous blocks come back with an empty ID.
func nested(body map[string]any, key string) []typedBlock {
	raw, ok := body[key]
	if !ok {
		return nil
	}
	var out []typedBlock
	for _, item := range asList(raw) {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if _, hasBody := m["body"]; hasBody {
			if _, hasType := m["type"]; hasType {
				out = append(out, blockFromMap(m))
				continue
			}
		}
		out = append(out, typedBlock{Type: key, Body: m})
	}
	return out
}

func asList(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	case []map[string]any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = t[i]
		}
		return out
	case []string:
		out := make([]any, len(t))
		for i := range t {
			out[i] = t[i]
		}
		return out
	}
	return []any{v}
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

// isWrapper reports whether m is the envelope BCL puts around a block that
// carries an identity: {type, id?, body}.
func isWrapper(m map[string]any) bool {
	if _, ok := m["body"].(map[string]any); !ok {
		return false
	}
	if _, ok := m["type"]; !ok {
		return false
	}
	for k := range m {
		switch k {
		case "type", "id", "body", "span":
		default:
			return false
		}
	}
	return true
}

// bodyMap returns the attributes of a block however BCL chose to represent
// it: a plain object, a {type, body} envelope, or a one-element list of either.
func bodyMap(v any) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		if isWrapper(t) {
			return t["body"].(map[string]any)
		}
		return t
	case []any:
		if len(t) == 1 {
			return bodyMap(t[0])
		}
	case []map[string]any:
		if len(t) == 1 {
			return bodyMap(t[0])
		}
	}
	return nil
}

func sub(m map[string]any, key string) map[string]any {
	if v, ok := m[key]; ok {
		return bodyMap(v)
	}
	return nil
}

func asString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case map[string]any:
		if s, ok := t["$datetime"].(string); ok {
			return s, true
		}
		if s, ok := t["$duration"].(string); ok {
			return s, true
		}
		if s, ok := t["$expr"].(string); ok {
			return s, true
		}
	case int64, int, int32, float64, float32, bool:
		return fmt.Sprint(t), true
	}
	return "", false
}

func str(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := asString(v); ok {
			return s
		}
	}
	return ""
}

func asFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int64:
		return float64(t), true
	case int:
		return float64(t), true
	case int32:
		return float64(t), true
	case uint64:
		return float64(t), true
	case string:
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	}
	return 0, false
}

func num(m map[string]any, key string, def float64) float64 {
	if v, ok := m[key]; ok {
		if f, ok := asFloat(v); ok {
			return f
		}
	}
	return def
}

func integer(m map[string]any, key string, def int) int {
	return int(num(m, key, float64(def)))
}

func boolean(m map[string]any, key string, def bool) bool {
	if v, ok := m[key]; ok {
		switch t := v.(type) {
		case bool:
			return t
		case string:
			switch strings.ToLower(t) {
			case "true", "yes", "on":
				return true
			case "false", "no", "off":
				return false
			}
		}
	}
	return def
}

func strs(m map[string]any, key string) []string {
	return asStrings(m[key])
}

func asStrings(v any) []string {
	var out []string
	for _, item := range asList(v) {
		if s, ok := asString(item); ok {
			out = append(out, s)
		}
	}
	return out
}

func asTime(v any) (time.Time, bool) {
	s, ok := asString(v)
	if !ok {
		if t, ok := v.(time.Time); ok {
			return t, true
		}
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func timeOf(m map[string]any, key string) time.Time {
	if v, ok := m[key]; ok {
		if t, ok := asTime(v); ok {
			return t
		}
	}
	return time.Time{}
}

// parseDuration accepts Go durations plus a "d" (day) suffix.
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func dur(m map[string]any, key string) time.Duration {
	v, ok := m[key]
	if !ok {
		return 0
	}
	if f, ok := v.(int64); ok { // bare number means seconds
		return time.Duration(f) * time.Second
	}
	if s, ok := asString(v); ok {
		if d, err := parseDuration(s); err == nil {
			return d
		}
	}
	return 0
}

// plain converts a decoded BCL value into plain Go values suitable for use as
// expression variables: special literal wrappers become strings, lists become
// []any and objects become map[string]any.
func plain(v any) any {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 1 {
			for _, k := range []string{"$datetime", "$duration", "$expr"} {
				if s, ok := t[k].(string); ok {
					return s
				}
			}
		}
		if isWrapper(t) {
			return plain(t["body"])
		}
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = plain(x)
		}
		return out
	case []any:
		if len(t) == 1 {
			if m, ok := t[0].(map[string]any); ok && isWrapper(m) {
				return plain(m["body"])
			}
		}
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = plain(x)
		}
		return out
	case []map[string]any:
		return plain(asList(t))
	}
	return v
}

func plainMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out, _ := plain(m).(map[string]any)
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// glob matches s against a pattern where "*" matches any run of characters
// (including ':' and '/') and "?" matches exactly one.
func glob(pattern, s string) bool {
	if pattern == "*" || pattern == s {
		return true
	}
	p, t := 0, 0
	star, mark := -1, 0
	for t < len(s) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[t]):
			p++
			t++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, t
			p++
		case star >= 0:
			p = star + 1
			mark++
			t = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func globAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if glob(p, s) {
			return true
		}
	}
	return false
}

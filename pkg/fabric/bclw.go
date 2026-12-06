package fabric

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// This file writes BCL. Every result the package prints (decisions, filters,
// leases, reports) goes through this writer, and the tests re-compile the
// output with the bcl package to prove it is valid BCL.

// ident is a bare BCL word, written unquoted.
type ident string

type writer struct {
	sb    strings.Builder
	depth int
}

func (w *writer) pad() string { return strings.Repeat("  ", w.depth) }

// open starts a block: `kind "id" {` or `kind {`.
func (w *writer) open(kind, id string) {
	if id == "" {
		fmt.Fprintf(&w.sb, "%s%s {\n", w.pad(), kind)
	} else {
		fmt.Fprintf(&w.sb, "%s%s %s {\n", w.pad(), kind, quote(id))
	}
	w.depth++
}

func (w *writer) close() {
	w.depth--
	fmt.Fprintf(&w.sb, "%s}\n", w.pad())
}

func (w *writer) comment(s string) {
	for _, line := range strings.Split(s, "\n") {
		fmt.Fprintf(&w.sb, "%s# %s\n", w.pad(), line)
	}
}

func (w *writer) blank() { w.sb.WriteByte('\n') }

// attr writes `name value`.
func (w *writer) attr(name string, v any) {
	fmt.Fprintf(&w.sb, "%s%s %s\n", w.pad(), attrName(name), formatValue(v))
}

// attrIf writes the attribute only when the value is non-zero.
func (w *writer) attrIf(name string, v any) {
	switch t := v.(type) {
	case string:
		if t == "" {
			return
		}
	case []string:
		if len(t) == 0 {
			return
		}
	case time.Time:
		if t.IsZero() {
			return
		}
	case time.Duration:
		if t == 0 {
			return
		}
	case nil:
		return
	}
	w.attr(name, v)
}

// mapBlock writes a map as a nested block with sorted keys.
func (w *writer) mapBlock(name string, m map[string]any) {
	if len(m) == 0 {
		return
	}
	w.open(name, "")
	w.mapBody(m)
	w.close()
}

func (w *writer) mapBody(m map[string]any) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if sub, ok := m[k].(map[string]any); ok {
			w.mapBlock(k, sub)
			continue
		}
		w.attr(k, m[k])
	}
}

func (w *writer) String() string { return w.sb.String() }

func attrName(s string) string {
	if s == "" {
		return "_"
	}
	var b strings.Builder
	for i, r := range s {
		ok := r == '_' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (i > 0 && r >= '0' && r <= '9')
		if !ok {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '$':
			b.WriteString(`$`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatValue(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case ident:
		return string(t)
	case string:
		return quote(t)
	case bool:
		return strconv.FormatBool(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case uint64:
		return strconv.FormatUint(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64)
	case float32:
		return strconv.FormatFloat(float64(t), 'g', -1, 32)
	case time.Time:
		if t.Nanosecond() != 0 { // keep sub-second precision; read back as text
			return quote(t.UTC().Format(time.RFC3339Nano))
		}
		return t.UTC().Format(time.RFC3339)
	case time.Duration:
		return quote(t.String())
	case Status:
		return t.String()
	case Effect:
		return t.String()
	case []string:
		parts := make([]string, len(t))
		for i, s := range t {
			parts[i] = quote(s)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case []any:
		parts := make([]string, len(t))
		for i, s := range t {
			parts[i] = formatValue(s)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case fmt.Stringer:
		return quote(t.String())
	}
	return quote(fmt.Sprint(v))
}

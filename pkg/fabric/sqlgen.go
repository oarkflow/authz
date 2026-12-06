package fabric

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Dialects the filter generator targets. "ansi" (the default) emits the
// portable subset: comparisons, IN, LIKE, IS NULL and the functions LOWER,
// UPPER, TRIM and ABS. The others add what each engine can express exactly.
const (
	DialectANSI     = "ansi"
	DialectPostgres = "postgres"
	DialectMySQL    = "mysql"
	DialectSQLite   = "sqlite"
)

func normalizeDialect(d string) (string, error) {
	switch strings.ToLower(d) {
	case "", DialectANSI:
		return DialectANSI, nil
	case DialectPostgres, "pg", "postgresql":
		return DialectPostgres, nil
	case DialectMySQL, "mariadb":
		return DialectMySQL, nil
	case DialectSQLite:
		return DialectSQLite, nil
	}
	return "", fmt.Errorf("fabric: unknown SQL dialect %q (ansi, postgres, mysql, sqlite)", d)
}

// SQLOptions configures rendering.
type SQLOptions struct {
	// Columns maps resource fields to column names.
	Columns map[string]string
	// Dollar renders $1-style placeholders (always on for postgres).
	Dollar  bool
	Dialect string
	// Table is the queried table (or its alias). Lists stored in child tables
	// are counted with correlated subqueries that refer back to it.
	Table string
	// Collections says where lists live; see Collection.
	Collections map[string]Collection
}

// Additional predicates the dialect generators understand. The residual
// reducer only produces one when the target dialect can express it exactly.

// PRegex matches a field against a regular expression.
type PRegex struct {
	Field      string
	Pattern    string
	IgnoreCase bool
}

// PArr tests a list column (postgres arrays).
type PArr struct {
	Field  string
	Op     string // overlap, contains_all, contained_by, has_elem, empty, nonempty
	Values []any
	Elem   TKind
}

// PCIDR tests an address column against networks.
type PCIDR struct {
	Field string
	Nets  []string
}

// PQuant applies a combinator to the elements of a list column. Pass and Fail
// are predicates over the element variable ("@var" fields); Mode says whether
// this node is the region where the quantifier passes or where it fails.
type PQuant struct {
	Field string
	Var   string
	Pass  Pred
	Fail  Pred
	Kind  GroupKind
	K, K2 int
	Mode  string // "pass" or "fail"
	// Coll is set when the list is stored in a child table rather than an
	// array column.
	Coll *Collection
}

func (p PRegex) String() string {
	op := "~"
	if p.IgnoreCase {
		op = "~*"
	}
	return fmt.Sprintf("%s %s '%s'", p.Field, op, p.Pattern)
}

func (p PArr) String() string {
	switch p.Op {
	case "empty", "nonempty":
		return fmt.Sprintf("%s IS %s", p.Field, strings.ToUpper(p.Op))
	}
	parts := make([]string, len(p.Values))
	for i, v := range p.Values {
		parts[i] = literal(v)
	}
	return fmt.Sprintf("%s %s [%s]", p.Field, strings.ToUpper(p.Op), strings.Join(parts, ", "))
}

func (p PCIDR) String() string {
	return fmt.Sprintf("%s IN NETWORK (%s)", p.Field, strings.Join(p.Nets, ", "))
}

func (p PQuant) String() string {
	body := p.Pass
	if p.Mode == "fail" {
		body = p.Fail
	}
	return fmt.Sprintf("%s of %s IN %s %s (%s)", phrase(p.Kind, p.K, p.K2, 0), strings.TrimPrefix(p.Var, "@"), p.Field, p.Mode, body)
}

var fnPattern = regexp.MustCompile(`^([a-z_]+)\((.+)\)$`)

// fnField wraps a field in a function: lower(resource.name).
func fnField(fn, field string) string { return fn + "(" + field + ")" }

// sqlFunc renders a field transform for a dialect. ok is false when the
// dialect cannot express it exactly; the reducer then leaves the check opaque.
// Times are read in UTC: the column and the session time zone must agree.
func sqlFunc(dialect, fn, c string) (string, bool) {
	switch fn {
	case "lower":
		return "LOWER(" + c + ")", true
	case "upper":
		return "UPPER(" + c + ")", true
	case "trim":
		return "TRIM(" + c + ")", true
	case "abs":
		return "ABS(" + c + ")", true
	}
	switch dialect {
	case DialectPostgres:
		switch fn {
		case "len":
			return "CHAR_LENGTH(" + c + ")", true
		case "cardinality":
			return "cardinality(" + c + ")", true
		case "hour":
			return "EXTRACT(HOUR FROM " + c + ")", true
		case "minute_of_day":
			return "(EXTRACT(HOUR FROM " + c + ") * 60 + EXTRACT(MINUTE FROM " + c + "))", true
		case "date":
			return "to_char(" + c + ", 'YYYY-MM-DD')", true
		case "weekday":
			return "LOWER(SUBSTR(to_char(" + c + ", 'Dy'), 1, 3))", true
		case "sum", "min", "max", "avg":
			return "(SELECT " + strings.ToUpper(fn) + "(e) FROM unnest(" + c + ") AS e)", true
		}
	case DialectMySQL:
		switch fn {
		case "len":
			return "CHAR_LENGTH(" + c + ")", true
		case "hour":
			return "HOUR(" + c + ")", true
		case "minute_of_day":
			return "(HOUR(" + c + ") * 60 + MINUTE(" + c + "))", true
		case "date":
			return "DATE_FORMAT(" + c + ", '%Y-%m-%d')", true
		case "weekday":
			return "LOWER(DATE_FORMAT(" + c + ", '%a'))", true
		}
	case DialectSQLite:
		switch fn {
		case "len":
			return "LENGTH(" + c + ")", true
		case "hour":
			return "CAST(strftime('%H', " + c + ") AS INTEGER)", true
		case "minute_of_day":
			return "(CAST(strftime('%H', " + c + ") AS INTEGER) * 60 + CAST(strftime('%M', " + c + ") AS INTEGER))", true
		case "date":
			return "strftime('%Y-%m-%d', " + c + ")", true
		case "weekday":
			return "CASE strftime('%w', " + c + ") WHEN '0' THEN 'sun' WHEN '1' THEN 'mon' WHEN '2' THEN 'tue' " +
				"WHEN '3' THEN 'wed' WHEN '4' THEN 'thu' WHEN '5' THEN 'fri' WHEN '6' THEN 'sat' END", true
		}
	}
	return "", false
}

func canFn(dialect, fn string) bool {
	_, ok := sqlFunc(dialect, fn, "x")
	return ok
}

// canRegex reports whether a regular expression can be pushed down. Engines
// disagree about regular-expression syntax (RE2 here, POSIX or PCRE there), so
// it is opt-in.
func canRegex(dialect string, ignoreCase bool) bool {
	switch dialect {
	case DialectPostgres, DialectMySQL:
		return true
	case DialectSQLite:
		return !ignoreCase
	}
	return false
}

// likeToGlob converts a LIKE pattern (with backslash escapes) to a GLOB
// pattern, for engines whose LIKE ignores case.
func likeToGlob(like string) string {
	var b strings.Builder
	lit := func(r rune) {
		switch r {
		case '*', '?', '[':
			b.WriteString("[" + string(r) + "]")
		default:
			b.WriteRune(r)
		}
	}
	rs := []rune(like)
	for i := 0; i < len(rs); i++ {
		switch rs[i] {
		case '\\':
			if i+1 < len(rs) {
				i++
				lit(rs[i])
			}
		case '%':
			b.WriteByte('*')
		case '_':
			b.WriteByte('?')
		default:
			lit(rs[i])
		}
	}
	return b.String()
}

func quantBounds(dialect string, kind GroupKind, k, k2 int, n string) (lo, hi string) {
	num := func(i int) string { return fmt.Sprint(i) }
	half := "(" + n + " / 2 + 1)"
	if dialect == DialectMySQL {
		half = "(" + n + " DIV 2 + 1)" // MySQL's / is not integer division
	}
	switch kind {
	case GAll:
		return n, n
	case GAny:
		return "1", n
	case GNone:
		return "0", "0"
	case GNot, GNand:
		return "0", "(" + n + " - 1)"
	case GOne:
		return "1", "1"
	case GMajority:
		return half, n
	case GAtLeast:
		return num(k), n
	case GAtMost:
		return "0", num(k)
	case GExactly:
		return num(k), num(k)
	case GBounded:
		return num(k), num(k2)
	}
	return "0", n
}

// ToSQL renders the predicate as a parameterized WHERE fragment in the
// portable dialect. See ToSQLWith.
func ToSQL(p Pred, columns map[string]string, dollar bool) (SQL, error) {
	return ToSQLWith(p, SQLOptions{Columns: columns, Dollar: dollar})
}

// ToSQLWith renders the predicate as a parameterized WHERE fragment.
//
// Field names are mapped through Columns (for example "resource.patient" to
// "patient_id") or, failing that, have a leading "resource." stripped; either
// way they must be plain identifiers, so a policy author cannot inject SQL
// through a field name. Values are always bound parameters. Opaque rules
// render as TRUE, which over-approximates: the result then has Exact=false and
// the caller must re-check the returned rows with Check.
func ToSQLWith(p Pred, o SQLOptions) (SQL, error) {
	d, err := normalizeDialect(o.Dialect)
	if err != nil {
		return SQL{}, err
	}
	dollar := o.Dollar || d == DialectPostgres
	var args []any
	var firstErr error
	place := func(v any) string {
		if t, ok := v.(time.Time); ok && d == DialectSQLite {
			v = t.UTC().Format(time.RFC3339) // sqlite stores times as text
		}
		args = append(args, v)
		if dollar {
			return fmt.Sprintf("$%d", len(args))
		}
		return "?"
	}
	fail := func(format string, a ...any) string {
		if firstErr == nil {
			firstErr = fmt.Errorf(format, a...)
		}
		return "NULL"
	}
	// Quantifier variables bound to a child table while their body renders,
	// and how deep inside such a subquery rendering is (plain columns of the
	// queried table must then be qualified, or they would bind to the child).
	collOf := map[string]*Collection{}
	inColl := 0
	var col func(field string) string
	col = func(field string) string {
		if strings.HasPrefix(field, "@") {
			v, rest, _ := strings.Cut(field[1:], ".")
			if !identPattern.MatchString(v) || strings.Contains(v, ".") {
				return fail("fabric: %q is not a plain variable name", field)
			}
			cl := collOf[v]
			if cl == nil {
				if rest != "" {
					return fail("fabric: %q reads a field of a list element, which needs a collection mapping", field)
				}
				return "el_" + v
			}
			if cl.JSONColumn != "" {
				return jsonElem(d, "el_"+v, rest, cl, fail)
			}
			if rest == "" {
				if cl.ValueColumn == "" {
					return fail("fabric: collection %q has no value_column, so its elements cannot be compared as values", cl.Table)
				}
				if !identPattern.MatchString(cl.ValueColumn) {
					return fail("fabric: %q is not a plain column name", cl.ValueColumn)
				}
				return "el_" + v + "." + cl.ValueColumn
			}
			c, ok := cl.Columns[rest]
			if !ok {
				c = rest
			}
			if !identPattern.MatchString(c) || strings.Contains(c, ".") {
				return fail("fabric: element field %q of collection %q is not a plain column name", rest, cl.Table)
			}
			return "el_" + v + "." + c
		}
		if m := fnPattern.FindStringSubmatch(field); m != nil {
			inner := col(m[2])
			s, ok := sqlFunc(d, m[1], inner)
			if !ok {
				return fail("fabric: the %s dialect cannot express %s(...)", d, m[1])
			}
			return s
		}
		c, ok := o.Columns[field]
		if !ok {
			c = strings.TrimPrefix(field, "resource.")
		}
		if !identPattern.MatchString(c) {
			return fail("fabric: field %q is not a plain column name", field)
		}
		if inColl > 0 {
			if o.Table == "" || !identPattern.MatchString(o.Table) {
				return fail("fabric: a list stored in a child table needs the queried table's name (table ...)")
			}
			if !strings.Contains(c, ".") {
				c = o.Table + "." + c
			}
		}
		return c
	}
	// text compares case-sensitively in every dialect
	text := func(c string, v any) string {
		if _, isStr := v.(string); isStr && d == DialectMySQL {
			return "BINARY " + c
		}
		return c
	}
	arrayArg := func(vals []any, elem TKind) (string, string) {
		cast := "text[]"
		switch elem {
		case TNumber:
			cast = "numeric[]"
		case TBool:
			cast = "boolean[]"
		}
		switch elem {
		case TNumber:
			out := make([]float64, len(vals))
			for i, v := range vals {
				out[i], _ = asFloat(v)
			}
			return place(out), cast
		case TBool:
			out := make([]bool, len(vals))
			for i, v := range vals {
				out[i], _ = v.(bool)
			}
			return place(out), cast
		}
		out := make([]string, len(vals))
		for i, v := range vals {
			out[i] = fmt.Sprint(v)
		}
		return place(out), cast
	}

	var render func(p Pred) (string, bool)
	renderAnd := func(kids []Pred, sep string) (string, bool) {
		parts, exact := make([]string, len(kids)), true
		for i, k := range kids {
			s, e := render(k)
			parts[i], exact = "("+s+")", exact && e
		}
		return strings.Join(parts, sep), exact
	}
	render = func(p Pred) (string, bool) {
		switch t := p.(type) {
		case PTrue:
			return "TRUE", true
		case PFalse:
			return "FALSE", true
		case POpaque:
			return "TRUE", false
		case PCmp:
			return fmt.Sprintf("%s %s %s", text(col(t.Field), t.Value), cmpSymbol(t.Op), place(t.Value)), true
		case PIn:
			if len(t.Values) == 0 {
				return "FALSE", true
			}
			ph := make([]string, len(t.Values))
			for i, v := range t.Values {
				ph[i] = place(v)
			}
			return fmt.Sprintf("%s IN (%s)", text(col(t.Field), t.Values[0]), strings.Join(ph, ", ")), true
		case PLike:
			c := col(t.Field)
			switch d {
			case DialectSQLite:
				return fmt.Sprintf("%s GLOB %s", c, place(likeToGlob(t.Pattern))), true
			case DialectMySQL:
				return fmt.Sprintf("%s LIKE BINARY %s ESCAPE '\\\\'", c, place(t.Pattern)), true
			}
			return fmt.Sprintf("%s LIKE %s ESCAPE '\\'", c, place(t.Pattern)), true
		case PNull:
			if t.IsNull {
				return col(t.Field) + " IS NULL", true
			}
			return col(t.Field) + " IS NOT NULL", true
		case PColCmp:
			return fmt.Sprintf("%s %s %s", col(t.Left), cmpSymbol(t.Op), col(t.Right)), true
		case PRegex:
			c := col(t.Field)
			switch d {
			case DialectPostgres:
				op := "~"
				if t.IgnoreCase {
					op = "~*"
				}
				return fmt.Sprintf("%s %s %s", c, op, place(t.Pattern)), true
			case DialectMySQL:
				flag := "'c'"
				if t.IgnoreCase {
					flag = "'i'"
				}
				return fmt.Sprintf("REGEXP_LIKE(%s, %s, %s)", c, place(t.Pattern), flag), true
			case DialectSQLite:
				return fmt.Sprintf("%s REGEXP %s", c, place(t.Pattern)), true
			}
			return "TRUE", false
		case PArr:
			if d != DialectPostgres {
				return "TRUE", false
			}
			c := col(t.Field)
			switch t.Op {
			case "empty":
				return "cardinality(" + c + ") = 0", true
			case "nonempty":
				return "cardinality(" + c + ") > 0", true
			case "has_elem":
				return fmt.Sprintf("%s = ANY(%s)", place(t.Values[0]), c), true
			}
			ph, cast := arrayArg(t.Values, t.Elem)
			op := map[string]string{"overlap": "&&", "contains_all": "@>", "contained_by": "<@"}[t.Op]
			return fmt.Sprintf("%s %s %s::%s", c, op, ph, cast), true
		case PCIDR:
			if d != DialectPostgres {
				return "TRUE", false
			}
			nets := make([]string, len(t.Nets))
			copy(nets, t.Nets)
			return fmt.Sprintf("(%s)::inet <<= ANY(%s::inet[])", col(t.Field), place(nets)), true
		case PQuant:
			if t.Coll != nil && t.Coll.JSONColumn != "" {
				cl := t.Coll
				if o.Table == "" || !identPattern.MatchString(o.Table) || !identPattern.MatchString(cl.JSONColumn) {
					return fail("fabric: a list stored as JSON needs the queried table's name (table ...) and a plain column name"), true
				}
				alias := "el_" + t.Var
				src, ok := jsonSource(d, o.Table+"."+cl.JSONColumn, alias, cl)
				if !ok {
					return fail("fabric: the %s dialect cannot read a JSON list", d), true
				}
				from := "FROM " + src + " WHERE 1 = 1"
				n := fmt.Sprintf("(SELECT COUNT(*) %s)", from)
				cnt := func(where string) string {
					return fmt.Sprintf("(SELECT COUNT(*) %s AND (%s))", from, where)
				}
				collOf[t.Var] = cl
				inColl++
				defer func() { inColl--; delete(collOf, t.Var) }()
				lo, hi := quantBounds(d, t.Kind, t.K, t.K2, n)
				if t.Mode == "fail" {
					fs, _ := render(t.Fail)
					ps, _ := render(t.Pass)
					return fmt.Sprintf("((%s - %s) < %s OR %s > %s)", n, cnt(fs), lo, cnt(ps), hi), true
				}
				ps, _ := render(t.Pass)
				fs, _ := render(t.Fail)
				return fmt.Sprintf("(%s >= %s AND (%s - %s) <= %s)", cnt(ps), lo, n, cnt(fs), hi), true
			}
			if t.Coll != nil {
				cl := t.Coll
				for _, id := range []string{cl.Table, cl.Parent} {
					if !identPattern.MatchString(id) {
						return fail("fabric: %q is not a plain table or column name", id), true
					}
				}
				key := cl.Key
				if key == "" {
					key = "id"
				}
				if o.Table == "" || !identPattern.MatchString(o.Table) || !identPattern.MatchString(key) {
					return fail("fabric: a list stored in a child table needs the queried table's name (table ...) and a plain key column"), true
				}
				outer := o.Table + "." + key
				alias := "el_" + t.Var
				corr := fmt.Sprintf("%s.%s = %s", alias, cl.Parent, outer)
				from := fmt.Sprintf("FROM %s AS %s WHERE %s", cl.Table, alias, corr)
				n := fmt.Sprintf("(SELECT COUNT(*) %s)", from)
				cnt := func(where string) string {
					return fmt.Sprintf("(SELECT COUNT(*) %s AND (%s))", from, where)
				}
				collOf[t.Var] = cl
				inColl++
				defer func() { inColl--; delete(collOf, t.Var) }()
				lo, hi := quantBounds(d, t.Kind, t.K, t.K2, n)
				// placeholders are positional in some dialects: render the
				// parts in the order they appear in the text
				if t.Mode == "fail" {
					fs, _ := render(t.Fail)
					ps, _ := render(t.Pass)
					return fmt.Sprintf("((%s - %s) < %s OR %s > %s)", n, cnt(fs), lo, cnt(ps), hi), true
				}
				ps, _ := render(t.Pass)
				fs, _ := render(t.Fail)
				return fmt.Sprintf("(%s >= %s AND (%s - %s) <= %s)", cnt(ps), lo, n, cnt(fs), hi), true
			}
			if d != DialectPostgres {
				return "TRUE", false
			}
			c := col(t.Field)
			alias := col("@" + t.Var)
			n := fmt.Sprintf("(SELECT COUNT(*) FROM unnest(%s) AS %s)", c, alias)
			cnt := func(where string) string {
				return fmt.Sprintf("(SELECT COUNT(*) FROM unnest(%s) AS %s WHERE %s)", c, alias, where)
			}
			lo, hi := quantBounds(d, t.Kind, t.K, t.K2, n)
			if t.Mode == "fail" {
				fs, _ := render(t.Fail) // textual order: fail count, then pass count
				ps, _ := render(t.Pass)
				return fmt.Sprintf("%s IS NOT NULL AND ((%s - %s) < %s OR %s > %s)", c, n, cnt(fs), lo, cnt(ps), hi), true
			}
			ps, _ := render(t.Pass)
			fs, _ := render(t.Fail)
			return fmt.Sprintf("%s IS NOT NULL AND %s >= %s AND (%s - %s) <= %s", c, cnt(ps), lo, n, cnt(fs), hi), true
		case PAnd:
			return renderAnd(t.Kids, " AND ")
		case POr:
			return renderAnd(t.Kids, " OR ")
		case PNot:
			if hasOpaque(t.Kid) {
				return "TRUE", false
			}
			s, e := render(t.Kid)
			return "NOT (" + s + ")", e
		}
		return "FALSE", true
	}
	sql, exact := render(p)
	if firstErr != nil {
		return SQL{}, firstErr
	}
	return SQL{Text: sql, Args: args, Exact: exact}, nil
}

// ---- lists stored as JSON ---------------------------------------------------

func jsonFieldNames(cl *Collection) []string {
	out := make([]string, 0, len(cl.Types))
	for k := range cl.Types {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// jsonSource is the row source that unnests a JSON array column.
func jsonSource(d, column, alias string, cl *Collection) (string, bool) {
	switch d {
	case DialectPostgres:
		return fmt.Sprintf("jsonb_array_elements(COALESCE((%s)::jsonb, '[]'::jsonb)) AS %s(j)", column, alias), true
	case DialectSQLite:
		return fmt.Sprintf("json_each(COALESCE(%s, '[]')) AS %s", column, alias), true
	case DialectMySQL:
		var cols []string
		for _, f := range jsonFieldNames(cl) {
			if !identPattern.MatchString(f) {
				continue
			}
			typ := map[string]string{"number": "DOUBLE", "bool": "TINYINT(1)", "time": "VARCHAR(40)"}[cl.Types[f]]
			if typ == "" {
				typ = "VARCHAR(512)"
			}
			cols = append(cols, fmt.Sprintf("%s %s PATH '$.%s' NULL ON EMPTY NULL ON ERROR", f, typ, f))
		}
		if cl.ValueType != "" || len(cols) == 0 {
			typ := map[string]string{"number": "DOUBLE", "bool": "TINYINT(1)", "time": "VARCHAR(40)"}[cl.ValueType]
			if typ == "" {
				typ = "VARCHAR(512)"
			}
			cols = append(cols, fmt.Sprintf("v_ %s PATH '$' NULL ON EMPTY NULL ON ERROR", typ))
		}
		return fmt.Sprintf("JSON_TABLE(COALESCE(%s, JSON_ARRAY()), '$[*]' COLUMNS(%s)) AS %s", column, strings.Join(cols, ", "), alias), true
	}
	return "", false
}

// jsonElem renders one field of a JSON element (or the element itself when
// field is empty) as a typed SQL expression.
func jsonElem(d, alias, field string, cl *Collection, fail func(string, ...any) string) string {
	typ := cl.ValueType
	if field != "" {
		if !identPattern.MatchString(field) {
			return fail("fabric: element field %q of a JSON list is not a plain name", field)
		}
		typ = cl.Types[field]
	}
	switch d {
	case DialectPostgres:
		var raw string
		if field == "" {
			raw = "(" + alias + ".j #>> '{}')"
		} else {
			raw = "(" + alias + ".j ->> '" + field + "')"
		}
		switch typ {
		case "number":
			return "(" + raw + ")::float8"
		case "bool":
			return "(" + raw + ")::boolean"
		case "time":
			return "(" + raw + ")::timestamptz"
		}
		return raw
	case DialectSQLite:
		if field == "" {
			return alias + ".value"
		}
		return "json_extract(" + alias + ".value, '$." + field + "')"
	case DialectMySQL:
		col := alias + "." + field
		if field == "" {
			col = alias + ".v_"
		}
		if typ == "time" {
			return "STR_TO_DATE(" + col + ", '%Y-%m-%dT%H:%i:%sZ')"
		}
		return col
	}
	return fail("fabric: the %s dialect cannot read a JSON list", d)
}

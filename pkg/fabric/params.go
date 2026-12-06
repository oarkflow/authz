package fabric

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/bcl"
)

// Inputs are the values a caller passes at execution time. A BCL file declares
// the inputs it accepts with `param` and reads them with BCL's own `context`
// functions or `${context.name}` placeholders:
//
//	param user string {
//	  required true
//	  description "who is asking"
//	}
//	param purpose string {
//	  default "treatment"
//	}
//
//	request "read-chart" {
//	  subject { id context("user") }
//	  env { purpose "${context.purpose}" }
//	}
//
// Nothing about a request has to be written into the file: the same template
// answers for any user, resource and purpose the caller passes.
type Inputs map[string]any

type paramDecl struct {
	Name        string
	Type        string
	Description string
	Required    bool
	Default     any
	HasDefault  bool
	File        string
}

// scanned is the cheap structural view of a BCL file: its params and the
// names of its top-level blocks, read without evaluating any placeholder.
type scanned struct {
	params []paramDecl
	blocks map[string][]string // block type -> ids
}

func scanSource(file string, src []byte) (*scanned, error) {
	doc, err := bcl.ParseFile(file, src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	sc := &scanned{blocks: map[string][]string{}}
	for _, item := range doc.Items {
		switch x := item.(type) {
		case *bcl.ParamDecl:
			p := paramDecl{Name: x.Name, Type: strings.ToLower(x.Type), Description: x.Description, Required: x.Required, File: file}
			if lit, ok := x.Default.(*bcl.Literal); ok {
				p.Default, p.HasDefault = lit.Data, true
			} else if x.Default != nil {
				return nil, fmt.Errorf("%s: param %q: default must be a literal value", file, x.Name)
			}
			sc.params = append(sc.params, p)
		case *bcl.Block:
			sc.blocks[x.Type] = append(sc.blocks[x.Type], x.ID)
		}
	}
	return sc, nil
}

// coerce converts a supplied value to the declared param type. Values arriving
// from a command line or an HTTP query are strings, so numbers, booleans and
// lists are parsed from text when needed.
func coerce(p paramDecl, v any) (any, error) {
	bad := func() (any, error) {
		return nil, fmt.Errorf("input %q: %v is not a valid %s", p.Name, v, p.Type)
	}
	switch p.Type {
	case "", "string", "any":
		if _, ok := v.(string); ok || v == nil {
			return v, nil
		}
		if t, ok := v.(time.Time); ok {
			return t.UTC().Format(time.RFC3339), nil
		}
		if d, ok := v.(time.Duration); ok {
			return d.String(), nil
		}
		return fmt.Sprint(v), nil
	case "number", "float", "int", "integer":
		switch t := v.(type) {
		case string:
			f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
			if err != nil {
				return bad()
			}
			if p.Type == "int" || p.Type == "integer" {
				if f != float64(int64(f)) {
					return bad()
				}
				return int64(f), nil
			}
			return f, nil
		default:
			f, ok := asFloat(v)
			if !ok {
				return bad()
			}
			if p.Type == "int" || p.Type == "integer" {
				return int64(f), nil
			}
			if i, isInt := v.(int64); isInt {
				return i, nil
			}
			return f, nil
		}
	case "bool", "boolean":
		switch t := v.(type) {
		case bool:
			return t, nil
		case string:
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "true", "yes", "1", "on":
				return true, nil
			case "false", "no", "0", "off":
				return false, nil
			}
		}
		return bad()
	case "list", "array":
		switch t := v.(type) {
		case []any:
			return t, nil
		case []string:
			return toAnySlice(t), nil
		case string:
			var out []any
			for _, part := range strings.Split(t, ",") {
				if part = strings.TrimSpace(part); part != "" {
					out = append(out, part)
				}
			}
			return out, nil
		}
		return bad()
	case "duration":
		s := fmt.Sprint(v)
		if _, err := parseDuration(s); err != nil {
			return bad()
		}
		return s, nil
	case "datetime", "time", "timestamp":
		s := fmt.Sprint(v)
		if t, ok := v.(time.Time); ok {
			s = t.UTC().Format(time.RFC3339)
		}
		if _, ok := asTime(s); !ok {
			return bad()
		}
		return s, nil
	}
	return v, nil
}

// resolveInputs applies defaults, enforces `required`, rejects undeclared
// names and coerces values, producing the map handed to BCL as `context`.
func resolveInputs(decls map[string]paramDecl, supplied Inputs) (map[string]any, error) {
	out := map[string]any{}
	for name, v := range supplied {
		if _, ok := decls[name]; !ok {
			return nil, fmt.Errorf("input %q is not declared by any param (declared: %s)", name, strings.Join(sortedKeys(decls), ", "))
		}
		cv, err := coerce(decls[name], v)
		if err != nil {
			return nil, err
		}
		out[name] = cv
	}
	var missing []string
	for _, name := range sortedKeys(decls) {
		p := decls[name]
		if _, ok := out[name]; ok {
			continue
		}
		switch {
		case p.HasDefault:
			cv, err := coerce(p, p.Default)
			if err != nil {
				return nil, fmt.Errorf("param %q default: %w", name, err)
			}
			out[name] = cv
		case p.Required:
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		var parts []string
		for _, m := range missing {
			d := decls[m]
			if d.Description != "" {
				parts = append(parts, fmt.Sprintf("%s (%s)", m, d.Description))
			} else {
				parts = append(parts, m)
			}
		}
		return nil, fmt.Errorf("missing required input(s): %s", strings.Join(parts, ", "))
	}
	return out, nil
}

func mergeInputs(base Inputs, over ...Inputs) Inputs {
	out := Inputs{}
	for k, v := range base {
		out[k] = v
	}
	for _, o := range over {
		for k, v := range o {
			out[k] = v
		}
	}
	return out
}

// ParseAssignments turns "name=value" strings (for example repeated -set
// flags) into Inputs.
func ParseAssignments(pairs []string) (Inputs, error) {
	in := Inputs{}
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("input %q must look like name=value", p)
		}
		in[strings.TrimSpace(k)] = v
	}
	return in, nil
}

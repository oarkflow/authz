// Package wasm is a small WebAssembly interpreter, written for running
// authorization plugins: untrusted code that gets a request in and a decision
// out. It decodes the binary format, runs the core instruction set (integers,
// floats, control flow, linear memory, tables, bulk memory, sign extension and
// saturating conversions) and does nothing else: there is no file, network or
// clock access unless the host provides an import for it.
//
// Every run is bounded. An Instance has a fuel budget (instructions), a memory
// cap, a call-depth cap, a value-stack cap and an optional deadline; running
// out of any of them traps. The decoder checks structure but does not do full
// type validation, so a malformed module can fail in odd ways at run time; the
// interpreter is memory safe regardless (every access is bounds checked and
// panics are turned into traps), but do not rely on it to reject invalid
// modules.
package wasm

import (
	"errors"
	"fmt"
	"math"
)

// ValType is a WebAssembly value type.
type ValType byte

// Value types.
const (
	I32       ValType = 0x7F
	I64       ValType = 0x7E
	F32       ValType = 0x7D
	F64       ValType = 0x7C
	FuncRef   ValType = 0x70
	ExternRef ValType = 0x6F
)

func (t ValType) String() string {
	switch t {
	case I32:
		return "i32"
	case I64:
		return "i64"
	case F32:
		return "f32"
	case F64:
		return "f64"
	case FuncRef:
		return "funcref"
	case ExternRef:
		return "externref"
	}
	return fmt.Sprintf("0x%02x", byte(t))
}

// FuncType is a function signature.
type FuncType struct {
	Params, Results []ValType
}

func (f FuncType) equal(o FuncType) bool {
	if len(f.Params) != len(o.Params) || len(f.Results) != len(o.Results) {
		return false
	}
	for i := range f.Params {
		if f.Params[i] != o.Params[i] {
			return false
		}
	}
	for i := range f.Results {
		if f.Results[i] != o.Results[i] {
			return false
		}
	}
	return true
}

func (f FuncType) String() string {
	s := "("
	for i, p := range f.Params {
		if i > 0 {
			s += " "
		}
		s += p.String()
	}
	s += ") -> ("
	for i, p := range f.Results {
		if i > 0 {
			s += " "
		}
		s += p.String()
	}
	return s + ")"
}

// Kinds of imports and exports.
const (
	KindFunc   byte = 0
	KindTable  byte = 1
	KindMemory byte = 2
	KindGlobal byte = 3
)

type limits struct {
	min, max uint32
	hasMax   bool
}

type importDef struct {
	module, name string
	kind         byte
	typeIdx      uint32 // functions
	lim          limits // tables and memories
	gtype        ValType
	gmut         bool
}

type exportDef struct {
	name  string
	kind  byte
	index uint32
}

type constExpr struct {
	code []byte
}

type globalDef struct {
	typ  ValType
	mut  bool
	init constExpr
}

type elemSeg struct {
	mode   byte // 0 active, 1 passive, 2 declarative
	table  uint32
	offset constExpr
	funcs  []int32 // -1 is null
}

type dataSeg struct {
	mode   byte // 0 active, 1 passive
	offset constExpr
	bytes  []byte
}

// instr is one decoded instruction. Branch targets of structured control are
// resolved while decoding so the interpreter never scans for them.
type instr struct {
	op  uint16 // 0xFC prefixed ops are 0x100 + sub-opcode
	arg uint32 // index, depth, parameter count of a block
	res uint32 // result count of a block
	imm uint64 // constants, memory offsets
	end int32  // pc of the matching `end` for block, loop and if
	els int32  // pc of `else` for if, or -1
}

type funcDef struct {
	typeIdx uint32
	nlocals int // locals beyond the parameters
	code    []instr
	tables  [][]uint32 // br_table targets, the last is the default
	bound   int        // an upper bound on the operand stack height
}

// Module is a decoded WebAssembly module. It is immutable and safe to share
// between goroutines; Instantiate makes the mutable state.
type Module struct {
	types     []FuncType
	imports   []importDef
	funcs     []funcDef // defined functions; index space is imports first
	tableLim  []limits
	memLim    *limits
	globals   []globalDef
	exports   []exportDef
	start     int64
	elems     []elemSeg
	datas     []dataSeg
	nImpFuncs int
	nImpGlob  int
	nImpTab   int
	nImpMem   int
	importFns []uint32 // type index of each imported function
}

// ErrMalformed is wrapped by every decoding error.
var ErrMalformed = errors.New("wasm: malformed module")

type reader struct {
	b   []byte
	pos int
}

func (r *reader) eof() bool { return r.pos >= len(r.b) }

func (r *reader) byte() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, fmt.Errorf("%w: unexpected end", ErrMalformed)
	}
	c := r.b[r.pos]
	r.pos++
	return c, nil
}

func (r *reader) u32() (uint32, error) {
	var res uint64
	var shift uint
	for i := 0; i < 5; i++ {
		c, err := r.byte()
		if err != nil {
			return 0, err
		}
		res |= uint64(c&0x7F) << shift
		if c&0x80 == 0 {
			if res > math.MaxUint32 {
				return 0, fmt.Errorf("%w: integer too large", ErrMalformed)
			}
			return uint32(res), nil
		}
		shift += 7
	}
	return 0, fmt.Errorf("%w: integer representation too long", ErrMalformed)
}

func (r *reader) s64(bits uint) (int64, error) {
	var res int64
	var shift uint
	var c byte
	for i := 0; i < 10; i++ {
		var err error
		c, err = r.byte()
		if err != nil {
			return 0, err
		}
		res |= int64(c&0x7F) << shift
		shift += 7
		if c&0x80 == 0 {
			break
		}
		if i == 9 {
			return 0, fmt.Errorf("%w: integer representation too long", ErrMalformed)
		}
	}
	if shift < 64 && c&0x40 != 0 {
		res |= -1 << shift
	}
	_ = bits
	return res, nil
}

func (r *reader) bytes(n uint32) ([]byte, error) {
	if uint64(r.pos)+uint64(n) > uint64(len(r.b)) {
		return nil, fmt.Errorf("%w: unexpected end", ErrMalformed)
	}
	out := r.b[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}

func (r *reader) name() (string, error) {
	n, err := r.u32()
	if err != nil {
		return "", err
	}
	b, err := r.bytes(n)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *reader) valType() (ValType, error) {
	c, err := r.byte()
	if err != nil {
		return 0, err
	}
	switch ValType(c) {
	case I32, I64, F32, F64, FuncRef, ExternRef:
		return ValType(c), nil
	}
	return 0, fmt.Errorf("%w: unsupported value type 0x%02x (SIMD and other proposals are not supported)", ErrMalformed, c)
}

func (r *reader) limits() (limits, error) {
	flag, err := r.byte()
	if err != nil {
		return limits{}, err
	}
	var l limits
	if flag > 1 {
		return l, fmt.Errorf("%w: shared or 64-bit memories are not supported", ErrMalformed)
	}
	if l.min, err = r.u32(); err != nil {
		return l, err
	}
	if flag == 1 {
		l.hasMax = true
		if l.max, err = r.u32(); err != nil {
			return l, err
		}
	}
	return l, nil
}

// Decode parses a module.
func Decode(b []byte) (*Module, error) {
	r := &reader{b: b}
	magic, err := r.bytes(4)
	if err != nil || string(magic) != "\x00asm" {
		return nil, fmt.Errorf("%w: missing \\0asm header", ErrMalformed)
	}
	ver, err := r.bytes(4)
	if err != nil || ver[0] != 1 || ver[1] != 0 || ver[2] != 0 || ver[3] != 0 {
		return nil, fmt.Errorf("%w: unsupported version", ErrMalformed)
	}
	m := &Module{start: -1}
	var funcTypeIdx []uint32
	for !r.eof() {
		id, err := r.byte()
		if err != nil {
			return nil, err
		}
		size, err := r.u32()
		if err != nil {
			return nil, err
		}
		body, err := r.bytes(size)
		if err != nil {
			return nil, err
		}
		sr := &reader{b: body}
		switch id {
		case 0: // custom
		case 1:
			err = m.decodeTypes(sr)
		case 2:
			err = m.decodeImports(sr)
		case 3:
			err = m.decodeFuncs(sr, &funcTypeIdx)
		case 4:
			err = m.decodeTables(sr)
		case 5:
			err = m.decodeMemory(sr)
		case 6:
			err = m.decodeGlobals(sr)
		case 7:
			err = m.decodeExports(sr)
		case 8:
			var s uint32
			s, err = sr.u32()
			m.start = int64(s)
		case 9:
			err = m.decodeElems(sr)
		case 10:
			err = m.decodeCode(sr, funcTypeIdx)
		case 11:
			err = m.decodeData(sr)
		case 12: // data count
		default:
			err = fmt.Errorf("%w: unknown section %d", ErrMalformed, id)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(m.funcs) != len(funcTypeIdx) {
		return nil, fmt.Errorf("%w: function and code sections disagree", ErrMalformed)
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	return m, nil
}

// check verifies that every index in the module refers to something that
// exists. It is not type validation, but it means the interpreter never
// indexes outside its own tables.
func (m *Module) check() error {
	nFuncs := uint32(m.nImpFuncs + len(m.funcs))
	nGlobals := uint32(m.nImpGlob + len(m.globals))
	nTables := uint32(m.nImpTab + len(m.tableLim))
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
	}
	for _, e := range m.exports {
		var limit uint32
		switch e.kind {
		case KindFunc:
			limit = nFuncs
		case KindTable:
			limit = nTables
		case KindMemory:
			limit = uint32(m.nImpMem)
			if m.memLim != nil {
				limit++
			}
		case KindGlobal:
			limit = nGlobals
		default:
			return bad("export %q has an unknown kind", e.name)
		}
		if e.index >= limit {
			return bad("export %q refers to a missing item", e.name)
		}
	}
	if m.start >= int64(nFuncs) {
		return bad("the start function does not exist")
	}
	for _, e := range m.elems {
		if e.mode == 0 && e.table >= nTables {
			return bad("an element segment refers to a missing table")
		}
		for _, f := range e.funcs {
			if f >= int32(nFuncs) {
				return bad("an element segment refers to a missing function")
			}
		}
	}
	for i, f := range m.funcs {
		ft := m.types[f.typeIdx]
		nLocals := uint32(len(ft.Params) + f.nlocals)
		for _, in := range f.code {
			switch in.op {
			case 0x10, 0xD2:
				if in.arg >= nFuncs {
					return bad("function %d calls a missing function", i+m.nImpFuncs)
				}
			case 0x11:
				if uint32(in.imm) >= nTables {
					return bad("function %d calls through a missing table", i+m.nImpFuncs)
				}
			case 0x20, 0x21, 0x22:
				if in.arg >= nLocals {
					return bad("function %d uses a missing local", i+m.nImpFuncs)
				}
			case 0x23, 0x24:
				if in.arg >= nGlobals {
					return bad("function %d uses a missing global", i+m.nImpFuncs)
				}
			case 0x25, 0x26, 0x10F, 0x110, 0x111:
				if in.arg >= nTables {
					return bad("function %d uses a missing table", i+m.nImpFuncs)
				}
			case 0x108, 0x109:
				if int(in.arg) >= len(m.datas) {
					return bad("function %d uses a missing data segment", i+m.nImpFuncs)
				}
			case 0x10C, 0x10D:
				if int(in.arg) >= len(m.elems) {
					return bad("function %d uses a missing element segment", i+m.nImpFuncs)
				}
				if in.op == 0x10C && uint32(in.imm) >= nTables {
					return bad("function %d uses a missing table", i+m.nImpFuncs)
				}
			case 0x10E:
				if in.arg >= nTables || uint32(in.imm) >= nTables {
					return bad("function %d uses a missing table", i+m.nImpFuncs)
				}
			case 0x0E:
				if int(in.arg) >= len(f.tables) {
					return bad("function %d has a broken br_table", i+m.nImpFuncs)
				}
			}
		}
	}
	return nil
}

func (m *Module) decodeTypes(r *reader) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		form, err := r.byte()
		if err != nil || form != 0x60 {
			return fmt.Errorf("%w: bad function type", ErrMalformed)
		}
		var ft FuncType
		for _, dst := range []*[]ValType{&ft.Params, &ft.Results} {
			c, err := r.u32()
			if err != nil {
				return err
			}
			for j := uint32(0); j < c; j++ {
				t, err := r.valType()
				if err != nil {
					return err
				}
				*dst = append(*dst, t)
			}
		}
		m.types = append(m.types, ft)
	}
	return nil
}

func (m *Module) decodeImports(r *reader) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		var d importDef
		if d.module, err = r.name(); err != nil {
			return err
		}
		if d.name, err = r.name(); err != nil {
			return err
		}
		if d.kind, err = r.byte(); err != nil {
			return err
		}
		switch d.kind {
		case KindFunc:
			if d.typeIdx, err = r.u32(); err != nil {
				return err
			}
			if int(d.typeIdx) >= len(m.types) {
				return fmt.Errorf("%w: import type out of range", ErrMalformed)
			}
			m.nImpFuncs++
			m.importFns = append(m.importFns, d.typeIdx)
		case KindTable:
			if _, err = r.byte(); err != nil {
				return err
			}
			if d.lim, err = r.limits(); err != nil {
				return err
			}
			m.nImpTab++
		case KindMemory:
			if d.lim, err = r.limits(); err != nil {
				return err
			}
			m.nImpMem++
		case KindGlobal:
			if d.gtype, err = r.valType(); err != nil {
				return err
			}
			mut, err := r.byte()
			if err != nil {
				return err
			}
			d.gmut = mut == 1
			m.nImpGlob++
		default:
			return fmt.Errorf("%w: unknown import kind", ErrMalformed)
		}
		m.imports = append(m.imports, d)
	}
	return nil
}

func (m *Module) decodeFuncs(r *reader, out *[]uint32) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		t, err := r.u32()
		if err != nil {
			return err
		}
		if int(t) >= len(m.types) {
			return fmt.Errorf("%w: function type out of range", ErrMalformed)
		}
		*out = append(*out, t)
	}
	return nil
}

func (m *Module) decodeTables(r *reader) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		if _, err := r.byte(); err != nil { // element type
			return err
		}
		l, err := r.limits()
		if err != nil {
			return err
		}
		m.tableLim = append(m.tableLim, l)
	}
	return nil
}

func (m *Module) decodeMemory(r *reader) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	if n > 1 {
		return fmt.Errorf("%w: multiple memories are not supported", ErrMalformed)
	}
	for i := uint32(0); i < n; i++ {
		l, err := r.limits()
		if err != nil {
			return err
		}
		m.memLim = &l
	}
	return nil
}

func (m *Module) readConstExpr(r *reader) (constExpr, error) {
	start := r.pos
	for {
		op, err := r.byte()
		if err != nil {
			return constExpr{}, err
		}
		switch op {
		case 0x0B:
			return constExpr{code: r.b[start:r.pos]}, nil
		case 0x41, 0x42:
			if _, err := r.s64(64); err != nil {
				return constExpr{}, err
			}
		case 0x43:
			if _, err := r.bytes(4); err != nil {
				return constExpr{}, err
			}
		case 0x44:
			if _, err := r.bytes(8); err != nil {
				return constExpr{}, err
			}
		case 0x23, 0xD2:
			if _, err := r.u32(); err != nil {
				return constExpr{}, err
			}
		case 0xD0:
			if _, err := r.byte(); err != nil {
				return constExpr{}, err
			}
		case 0x6A, 0x6B, 0x6C, 0x7C, 0x7D, 0x7E: // extended constants
		default:
			return constExpr{}, fmt.Errorf("%w: instruction 0x%02x is not allowed in a constant expression", ErrMalformed, op)
		}
	}
}

func (m *Module) decodeGlobals(r *reader) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		t, err := r.valType()
		if err != nil {
			return err
		}
		mut, err := r.byte()
		if err != nil {
			return err
		}
		e, err := m.readConstExpr(r)
		if err != nil {
			return err
		}
		m.globals = append(m.globals, globalDef{typ: t, mut: mut == 1, init: e})
	}
	return nil
}

func (m *Module) decodeExports(r *reader) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		var e exportDef
		if e.name, err = r.name(); err != nil {
			return err
		}
		if e.kind, err = r.byte(); err != nil {
			return err
		}
		if e.index, err = r.u32(); err != nil {
			return err
		}
		m.exports = append(m.exports, e)
	}
	return nil
}

func (m *Module) decodeElems(r *reader) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		flag, err := r.u32()
		if err != nil {
			return err
		}
		var seg elemSeg
		exprs := flag&4 != 0
		switch {
		case flag&1 == 0: // active
			if flag&2 != 0 {
				if seg.table, err = r.u32(); err != nil {
					return err
				}
			}
			if seg.offset, err = m.readConstExpr(r); err != nil {
				return err
			}
		case flag&2 == 0:
			seg.mode = 1
		default:
			seg.mode = 2
		}
		if flag&3 != 0 { // elemkind or reftype byte
			if _, err := r.byte(); err != nil {
				return err
			}
		}
		c, err := r.u32()
		if err != nil {
			return err
		}
		for j := uint32(0); j < c; j++ {
			if exprs {
				e, err := m.readConstExpr(r)
				if err != nil {
					return err
				}
				// ref.func f / ref.null
				if len(e.code) >= 2 && e.code[0] == 0xD2 {
					rr := &reader{b: e.code[1:]}
					f, _ := rr.u32()
					seg.funcs = append(seg.funcs, int32(f))
				} else {
					seg.funcs = append(seg.funcs, -1)
				}
				continue
			}
			f, err := r.u32()
			if err != nil {
				return err
			}
			seg.funcs = append(seg.funcs, int32(f))
		}
		m.elems = append(m.elems, seg)
	}
	return nil
}

func (m *Module) decodeData(r *reader) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		flag, err := r.u32()
		if err != nil {
			return err
		}
		var seg dataSeg
		switch flag {
		case 0:
			if seg.offset, err = m.readConstExpr(r); err != nil {
				return err
			}
		case 1:
			seg.mode = 1
		case 2:
			if _, err = r.u32(); err != nil {
				return err
			}
			if seg.offset, err = m.readConstExpr(r); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: bad data segment", ErrMalformed)
		}
		c, err := r.u32()
		if err != nil {
			return err
		}
		if seg.bytes, err = r.bytes(c); err != nil {
			return err
		}
		m.datas = append(m.datas, seg)
	}
	return nil
}

func (m *Module) decodeCode(r *reader, typeIdx []uint32) error {
	n, err := r.u32()
	if err != nil {
		return err
	}
	if int(n) != len(typeIdx) {
		return fmt.Errorf("%w: function and code sections disagree", ErrMalformed)
	}
	for i := uint32(0); i < n; i++ {
		size, err := r.u32()
		if err != nil {
			return err
		}
		body, err := r.bytes(size)
		if err != nil {
			return err
		}
		fd, err := m.decodeFunc(&reader{b: body}, typeIdx[i])
		if err != nil {
			return fmt.Errorf("function %d: %w", int(i)+m.nImpFuncs, err)
		}
		m.funcs = append(m.funcs, fd)
	}
	return nil
}

// Exports lists the names of the module's exports of a kind.
func (m *Module) Exports(kind byte) []string {
	var out []string
	for _, e := range m.exports {
		if e.kind == kind {
			out = append(out, e.name)
		}
	}
	return out
}

// Import describes one import a host must satisfy.
type Import struct {
	Module, Name string
	Kind         byte
	Type         FuncType // for functions
}

// Imports lists what the module needs from its host.
func (m *Module) Imports() []Import {
	var out []Import
	for _, d := range m.imports {
		im := Import{Module: d.module, Name: d.name, Kind: d.kind}
		if d.kind == KindFunc {
			im.Type = m.types[d.typeIdx]
		}
		out = append(out, im)
	}
	return out
}

// ExportedFunc returns the signature of an exported function.
func (m *Module) ExportedFunc(name string) (FuncType, bool) {
	for _, e := range m.exports {
		if e.name == name && e.kind == KindFunc {
			return m.funcType(e.index), true
		}
	}
	return FuncType{}, false
}

func (m *Module) funcType(idx uint32) FuncType {
	if int(idx) < m.nImpFuncs {
		return m.types[m.importFns[idx]]
	}
	return m.types[m.funcs[int(idx)-m.nImpFuncs].typeIdx]
}

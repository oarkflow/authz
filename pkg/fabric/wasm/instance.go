package wasm

import (
	"errors"
	"fmt"
	"time"
)

const pageSize = 65536

// Default limits. A plugin that needs more must ask for it in its Config.
const (
	DefaultFuel     = 20_000_000
	DefaultMaxPages = 256 // 16 MiB
	DefaultMaxDepth = 512
	DefaultMaxStack = 1 << 20
)

// HostFunc is a function the host provides to the module.
type HostFunc struct {
	Type FuncType
	Fn   func(in *Instance, args []uint64) ([]uint64, error)
}

// Config bounds one instance.
type Config struct {
	Fuel     uint64    // instruction budget for each Call; 0 means DefaultFuel
	MaxPages uint32    // linear memory cap in 64 KiB pages; 0 means DefaultMaxPages
	MaxDepth int       // call depth; 0 means DefaultMaxDepth
	MaxStack int       // value stack entries; 0 means DefaultMaxStack
	Deadline time.Time // zero means none
	// Imports provides host functions, keyed "module.name".
	Imports map[string]HostFunc
}

func (c *Config) fill() {
	if c.Fuel == 0 {
		c.Fuel = DefaultFuel
	}
	if c.MaxPages == 0 {
		c.MaxPages = DefaultMaxPages
	}
	if c.MaxDepth == 0 {
		c.MaxDepth = DefaultMaxDepth
	}
	if c.MaxStack == 0 {
		c.MaxStack = DefaultMaxStack
	}
}

// Trap is a run-time failure of the module: an unreachable instruction, an
// out-of-bounds access, an exhausted limit.
type Trap struct{ Reason string }

func (t *Trap) Error() string { return "wasm trap: " + t.Reason }

func trap(format string, a ...any) { panic(&Trap{Reason: fmt.Sprintf(format, a...)}) }

// hostError carries an error returned by a host function through a panic.
type hostError struct{ err error }

type label struct {
	cont   int32
	height int32
	arity  int32
	loop   bool
}

// Instance is a module with its own memory, globals and tables. It is not
// safe for concurrent use.
type Instance struct {
	m        *Module
	cfg      Config
	mem      []byte
	maxPages uint32
	globals  []uint64
	tables   [][]int32
	dataGone []bool
	elemGone []bool
	host     []HostFunc

	stack  []uint64
	sp     int
	labels []label
	depth  int
	fuel   uint64
	tick   uint32

	// Data is free for the host: WASI state, for example.
	Data any
}

// Snapshot is the state of an instance after initialization. Instantiating
// from it skips the start function and gives each run a fresh copy.
type Snapshot struct {
	mem      []byte
	globals  []uint64
	tables   [][]int32
	dataGone []bool
	elemGone []bool
}

// Snapshot captures the instance's state.
func (in *Instance) Snapshot() *Snapshot {
	s := &Snapshot{
		mem:      append([]byte(nil), in.mem...),
		globals:  append([]uint64(nil), in.globals...),
		dataGone: append([]bool(nil), in.dataGone...),
		elemGone: append([]bool(nil), in.elemGone...),
	}
	for _, t := range in.tables {
		s.tables = append(s.tables, append([]int32(nil), t...))
	}
	return s
}

// ErrImport is returned when the host cannot satisfy an import.
var ErrImport = errors.New("wasm: unsatisfied import")

// Instantiate creates an instance, runs the start function if there is one and
// initializes memory and tables from the module's segments.
func (m *Module) Instantiate(cfg Config) (*Instance, error) {
	return m.instantiate(cfg, nil)
}

// InstantiateFrom creates an instance whose state is a copy of a snapshot.
func (m *Module) InstantiateFrom(cfg Config, s *Snapshot) (*Instance, error) {
	return m.instantiate(cfg, s)
}

func (m *Module) instantiate(cfg Config, snap *Snapshot) (in *Instance, err error) {
	cfg.fill()
	in = &Instance{m: m, cfg: cfg, maxPages: cfg.MaxPages}
	defer func() {
		if r := recover(); r != nil {
			in, err = nil, toError(r)
		}
	}()
	for _, d := range m.imports {
		switch d.kind {
		case KindFunc:
			key := d.module + "." + d.name
			h, ok := cfg.Imports[key]
			if !ok {
				return nil, fmt.Errorf("%w: %s", ErrImport, key)
			}
			if !h.Type.equal(m.types[d.typeIdx]) {
				return nil, fmt.Errorf("%w: %s has type %s, the module expects %s", ErrImport, key, h.Type, m.types[d.typeIdx])
			}
			in.host = append(in.host, h)
		default:
			return nil, fmt.Errorf("%w: %s.%s (imported tables, memories and globals are not supported)", ErrImport, d.module, d.name)
		}
	}
	if m.memLim != nil {
		if m.memLim.min > in.maxPages {
			return nil, fmt.Errorf("wasm: the module needs %d pages of memory, the limit is %d", m.memLim.min, in.maxPages)
		}
		if m.memLim.hasMax && m.memLim.max < in.maxPages {
			in.maxPages = m.memLim.max
		}
	}
	if snap != nil {
		in.mem = append([]byte(nil), snap.mem...)
		in.globals = append([]uint64(nil), snap.globals...)
		in.dataGone = append([]bool(nil), snap.dataGone...)
		in.elemGone = append([]bool(nil), snap.elemGone...)
		for _, t := range snap.tables {
			in.tables = append(in.tables, append([]int32(nil), t...))
		}
		return in, nil
	}
	if m.memLim != nil {
		in.mem = make([]byte, int(m.memLim.min)*pageSize)
	}
	for _, g := range m.globals {
		v, err := in.evalConst(g.init)
		if err != nil {
			return nil, err
		}
		in.globals = append(in.globals, v)
	}
	for _, l := range m.tableLim {
		if l.min > 1<<20 {
			return nil, fmt.Errorf("wasm: table of %d entries is too large", l.min)
		}
		t := make([]int32, l.min)
		for i := range t {
			t[i] = -1
		}
		in.tables = append(in.tables, t)
	}
	in.elemGone = make([]bool, len(m.elems))
	in.dataGone = make([]bool, len(m.datas))
	for i, e := range m.elems {
		switch e.mode {
		case 0:
			off, err := in.evalConst(e.offset)
			if err != nil {
				return nil, err
			}
			if int(e.table) >= len(in.tables) {
				return nil, fmt.Errorf("%w: element segment for a missing table", ErrMalformed)
			}
			t := in.tables[e.table]
			o := uint64(uint32(off))
			if o+uint64(len(e.funcs)) > uint64(len(t)) {
				return nil, errors.New("wasm: element segment does not fit in its table")
			}
			copy(t[o:], e.funcs)
			in.elemGone[i] = true
		case 2:
			in.elemGone[i] = true
		}
	}
	for i, d := range m.datas {
		if d.mode != 0 {
			continue
		}
		off, err := in.evalConst(d.offset)
		if err != nil {
			return nil, err
		}
		o := uint64(uint32(off))
		if o+uint64(len(d.bytes)) > uint64(len(in.mem)) {
			return nil, errors.New("wasm: data segment does not fit in memory")
		}
		copy(in.mem[o:], d.bytes)
		in.dataGone[i] = true
	}
	if m.start >= 0 {
		in.fuel = cfg.Fuel
		in.invoke(uint32(m.start))
		in.sp = 0
	}
	return in, nil
}

func (in *Instance) evalConst(e constExpr) (uint64, error) {
	r := &reader{b: e.code}
	var st []uint64
	pop := func() uint64 {
		v := st[len(st)-1]
		st = st[:len(st)-1]
		return v
	}
	for {
		op, err := r.byte()
		if err != nil {
			return 0, err
		}
		switch op {
		case 0x0B:
			if len(st) != 1 {
				return 0, fmt.Errorf("%w: bad constant expression", ErrMalformed)
			}
			return st[0], nil
		case 0x41:
			v, _ := r.s64(32)
			st = append(st, uint64(uint32(int32(v))))
		case 0x42:
			v, _ := r.s64(64)
			st = append(st, uint64(v))
		case 0x43:
			b, _ := r.bytes(4)
			st = append(st, uint64(b[0])|uint64(b[1])<<8|uint64(b[2])<<16|uint64(b[3])<<24)
		case 0x44:
			b, _ := r.bytes(8)
			var v uint64
			for i := 7; i >= 0; i-- {
				v = v<<8 | uint64(b[i])
			}
			st = append(st, v)
		case 0x23:
			idx, _ := r.u32()
			if int(idx) >= len(in.globals) {
				return 0, fmt.Errorf("%w: constant expression reads an unknown global", ErrMalformed)
			}
			st = append(st, in.globals[idx])
		case 0xD0:
			r.byte()
			st = append(st, 0)
		case 0xD2:
			idx, _ := r.u32()
			st = append(st, uint64(idx)+1)
		case 0x6A:
			b, a := pop(), pop()
			st = append(st, uint64(uint32(a)+uint32(b)))
		case 0x6B:
			b, a := pop(), pop()
			st = append(st, uint64(uint32(a)-uint32(b)))
		case 0x6C:
			b, a := pop(), pop()
			st = append(st, uint64(uint32(a)*uint32(b)))
		case 0x7C:
			b, a := pop(), pop()
			st = append(st, a+b)
		case 0x7D:
			b, a := pop(), pop()
			st = append(st, a-b)
		case 0x7E:
			b, a := pop(), pop()
			st = append(st, a*b)
		}
	}
}

func toError(r any) error {
	switch t := r.(type) {
	case *Trap:
		return t
	case hostError:
		return t.err
	case error:
		return &Trap{Reason: "internal error: " + t.Error()}
	}
	return &Trap{Reason: fmt.Sprint(r)}
}

// Memory returns the instance's linear memory. The slice is invalidated when
// the memory grows, so do not hold it across a Call.
func (in *Instance) Memory() []byte { return in.mem }

// ReadMemory copies n bytes from linear memory.
func (in *Instance) ReadMemory(ptr, n uint32) ([]byte, error) {
	if uint64(ptr)+uint64(n) > uint64(len(in.mem)) {
		return nil, &Trap{Reason: fmt.Sprintf("memory access out of bounds (%d bytes at %d)", n, ptr)}
	}
	return append([]byte(nil), in.mem[ptr:ptr+n]...), nil
}

// WriteMemory copies bytes into linear memory.
func (in *Instance) WriteMemory(ptr uint32, b []byte) error {
	if uint64(ptr)+uint64(len(b)) > uint64(len(in.mem)) {
		return &Trap{Reason: fmt.Sprintf("memory access out of bounds (%d bytes at %d)", len(b), ptr)}
	}
	copy(in.mem[ptr:], b)
	return nil
}

// HasExport reports whether the module exports a function.
func (in *Instance) HasExport(name string) bool {
	_, ok := in.m.ExportedFunc(name)
	return ok
}

// Call runs an exported function. Arguments and results are raw 64-bit
// values: integers zero-extended, floats as their IEEE bit patterns.
func (in *Instance) Call(name string, args ...uint64) (results []uint64, err error) {
	var idx int64 = -1
	for _, e := range in.m.exports {
		if e.name == name && e.kind == KindFunc {
			idx = int64(e.index)
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("wasm: the module does not export a function %q", name)
	}
	ft := in.m.funcType(uint32(idx))
	if len(args) != len(ft.Params) {
		return nil, fmt.Errorf("wasm: %s takes %d arguments, got %d", name, len(ft.Params), len(args))
	}
	defer func() {
		if r := recover(); r != nil {
			results, err = nil, toError(r)
		}
		in.sp, in.depth, in.labels = 0, 0, in.labels[:0]
	}()
	in.fuel = in.cfg.Fuel
	in.sp, in.depth = 0, 0
	if len(in.stack) < 1024 {
		in.stack = make([]uint64, 1024)
	}
	copy(in.stack, args)
	in.sp = len(args)
	in.invoke(uint32(idx))
	n := len(ft.Results)
	if in.sp < n {
		trap("function returned too few values")
	}
	out := make([]uint64, n)
	copy(out, in.stack[in.sp-n:in.sp])
	return out, nil
}

// FuelUsed reports how much of the fuel budget the last Call consumed.
func (in *Instance) FuelUsed() uint64 { return in.cfg.Fuel - in.fuel }

func (in *Instance) invoke(fidx uint32) {
	if int(fidx) < in.m.nImpFuncs {
		h := in.host[fidx]
		n := len(h.Type.Params)
		if in.sp < n {
			trap("stack underflow")
		}
		args := append([]uint64(nil), in.stack[in.sp-n:in.sp]...)
		in.sp -= n
		res, err := h.Fn(in, args)
		if err != nil {
			panic(hostError{err})
		}
		if len(res) != len(h.Type.Results) {
			trap("host function returned %d values, expected %d", len(res), len(h.Type.Results))
		}
		in.ensure(in.sp + len(res))
		copy(in.stack[in.sp:], res)
		in.sp += len(res)
		return
	}
	in.depth++
	if in.depth > in.cfg.MaxDepth {
		trap("call stack exhausted")
	}
	in.run(&in.m.funcs[int(fidx)-in.m.nImpFuncs])
	in.depth--
}

// ensure makes room for n entries on the value stack.
func (in *Instance) ensure(n int) {
	if n > in.cfg.MaxStack {
		trap("value stack exhausted")
	}
	if n > len(in.stack) {
		size := 2 * len(in.stack)
		if size < n {
			size = n
		}
		if size > in.cfg.MaxStack {
			size = in.cfg.MaxStack
		}
		ns := make([]uint64, size)
		copy(ns, in.stack)
		in.stack = ns
	}
}

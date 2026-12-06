package wasm

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A tiny assembler for the modules these tests need.

func leb(n uint64) []byte {
	var out []byte
	for {
		b := byte(n & 0x7F)
		n >>= 7
		if n != 0 {
			out = append(out, b|0x80)
		} else {
			return append(out, b)
		}
	}
}

func sleb(n int64) []byte {
	var out []byte
	for {
		b := byte(n & 0x7F)
		n >>= 7
		if (n == 0 && b&0x40 == 0) || (n == -1 && b&0x40 != 0) {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func section(id byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	return append(append([]byte{id}, leb(uint64(len(body)))...), body...)
}

func vec(items ...[]byte) []byte { return append(leb(uint64(len(items))), bytes.Join(items, nil)...) }
func name(s string) []byte       { return append(leb(uint64(len(s))), s...) }

type tfn struct {
	params, results []ValType
	body            []byte // without the final end
	export          string
}

type tmod struct {
	fns      []tfn
	imports  [][]byte // pre-encoded
	memPages int      // 0 means no memory
	maxPages int      // 0 means none
	data     []byte   // placed at offset 0
	table    []int    // function indexes
}

func (m tmod) build() []byte {
	var types [][]byte
	for _, f := range m.fns {
		ps, rs := []byte{}, []byte{}
		for _, p := range f.params {
			ps = append(ps, byte(p))
		}
		for _, r := range f.results {
			rs = append(rs, byte(r))
		}
		types = append(types, append(append([]byte{0x60}, vec(bytesToItems(ps)...)...), vec(bytesToItems(rs)...)...))
	}
	out := []byte("\x00asm\x01\x00\x00\x00")
	// extra import types come first, so imports are described as (module, name, typeIdx)
	out = append(out, section(1, vec(append(m.importTypes(), types...)...))...)
	if len(m.imports) > 0 {
		out = append(out, section(2, vec(m.imports...))...)
	}
	var fidx [][]byte
	nImpTypes := len(m.importTypes())
	for i := range m.fns {
		fidx = append(fidx, leb(uint64(nImpTypes+i)))
	}
	out = append(out, section(3, vec(fidx...))...)
	if len(m.table) > 0 {
		out = append(out, section(4, vec(append([]byte{0x70, 0x00}, leb(uint64(len(m.table)))...)))...)
	}
	if m.memPages > 0 {
		lim := append([]byte{0x00}, leb(uint64(m.memPages))...)
		if m.maxPages > 0 {
			lim = append([]byte{0x01}, append(leb(uint64(m.memPages)), leb(uint64(m.maxPages))...)...)
		}
		out = append(out, section(5, vec(lim))...)
	}
	var exports [][]byte
	nImp := len(m.imports)
	for i, f := range m.fns {
		if f.export != "" {
			exports = append(exports, append(append(name(f.export), 0x00), leb(uint64(nImp+i))...))
		}
	}
	if m.memPages > 0 {
		exports = append(exports, append(append(name("memory"), 0x02), 0x00))
	}
	out = append(out, section(7, vec(exports...))...)
	if len(m.table) > 0 {
		var idx [][]byte
		for _, f := range m.table {
			idx = append(idx, leb(uint64(f)))
		}
		out = append(out, section(9, vec(append(append([]byte{0x00, 0x41, 0x00, 0x0B}, leb(uint64(len(idx)))...), bytes.Join(idx, nil)...)))...)
	}
	var codes [][]byte
	for _, f := range m.fns {
		body := append(append([]byte{0x00}, f.body...), 0x0B)
		codes = append(codes, append(leb(uint64(len(body))), body...))
	}
	out = append(out, section(10, vec(codes...))...)
	if len(m.data) > 0 {
		out = append(out, section(11, vec(append(append([]byte{0x00, 0x41, 0x00, 0x0B}, leb(uint64(len(m.data)))...), m.data...)))...)
	}
	return out
}

// importTypes is a single type, (i32) -> i32, used by imported functions.
func (m tmod) importTypes() [][]byte {
	if len(m.imports) == 0 {
		return nil
	}
	return [][]byte{{0x60, 0x01, byte(I32), 0x01, byte(I32)}}
}

func bytesToItems(b []byte) [][]byte {
	out := make([][]byte, len(b))
	for i := range b {
		out[i] = []byte{b[i]}
	}
	return out
}

func mustInst(t *testing.T, m tmod, cfg Config) *Instance {
	t.Helper()
	mod, err := Decode(m.build())
	if err != nil {
		t.Fatal(err)
	}
	in, err := mod.Instantiate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func expectTrap(t *testing.T, in *Instance, fn string, want string, args ...uint64) {
	t.Helper()
	_, err := in.Call(fn, args...)
	var tr *Trap
	if !errors.As(err, &tr) || !strings.Contains(tr.Reason, want) {
		t.Errorf("%s%v: got %v, want a trap containing %q", fn, args, err, want)
	}
}

func TestTraps(t *testing.T) {
	i32, f64 := []ValType{I32}, []ValType{F64}
	in := mustInst(t, tmod{memPages: 1, fns: []tfn{
		{params: []ValType{I32, I32}, results: i32, export: "div", body: []byte{0x20, 0, 0x20, 1, 0x6D}},
		{params: []ValType{I32, I32}, results: i32, export: "rem", body: []byte{0x20, 0, 0x20, 1, 0x6F}},
		{params: f64, results: i32, export: "trunc", body: []byte{0x20, 0, 0xAA}},
		{params: nil, results: nil, export: "boom", body: []byte{0x00}},
		{params: i32, results: i32, export: "load", body: []byte{0x20, 0, 0x28, 0x02, 0x00}},
		{params: i32, results: nil, export: "store", body: []byte{0x20, 0, 0x41, 0x01, 0x36, 0x02, 0x00}},
		{params: nil, results: nil, export: "spin", body: []byte{0x03, 0x40, 0x0C, 0x00, 0x0B}},
		{params: i32, results: i32, export: "recurse", body: []byte{0x20, 0, 0x10, 0x07}},
		{params: i32, results: i32, export: "grow", body: []byte{0x20, 0, 0x40, 0x00}},
	}}, Config{Fuel: 100_000, MaxPages: 4, MaxDepth: 50})
	neg := func(n int32) uint64 { return uint64(uint32(n)) }
	expectTrap(t, in, "div", "divide by zero", 1, 0)
	expectTrap(t, in, "div", "integer overflow", neg(-2147483648), neg(-1))
	expectTrap(t, in, "rem", "divide by zero", 1, 0)
	if r, err := in.Call("rem", neg(-2147483648), neg(-1)); err != nil || r[0] != 0 {
		t.Errorf("INT_MIN %% -1 must be 0, got %v %v", r, err)
	}
	expectTrap(t, in, "trunc", "invalid conversion", 0x7ff8000000000000)
	expectTrap(t, in, "trunc", "integer overflow", 0x41e0000000000000) // 2147483648.0
	expectTrap(t, in, "boom", "unreachable")
	expectTrap(t, in, "load", "out of bounds", 65533) // 4 bytes straddle the end of the single page
	expectTrap(t, in, "store", "out of bounds", 1<<31)
	if _, err := in.Call("load", 65532); err != nil {
		t.Errorf("the last word of memory is readable: %v", err)
	}
	expectTrap(t, in, "spin", "out of fuel")
	expectTrap(t, in, "recurse", "call stack exhausted", 1)
	// the memory cap: 4 pages, 1 in use
	if r, _ := in.Call("grow", 3); r[0] != 1 {
		t.Errorf("growing within the cap returns the old size, got %d", r[0])
	}
	if r, _ := in.Call("grow", 1); uint32(r[0]) != 0xFFFFFFFF {
		t.Errorf("growing past the cap must fail with -1, got %d", int32(r[0]))
	}
	// a trap leaves the instance usable
	if r, err := in.Call("div", 10, 2); err != nil || r[0] != 5 {
		t.Errorf("after a trap: %v %v", r, err)
	}
}

func TestDeadline(t *testing.T) {
	in := mustInst(t, tmod{fns: []tfn{{export: "spin", body: []byte{0x03, 0x40, 0x0C, 0x00, 0x0B}}}},
		Config{Fuel: 1 << 62, Deadline: time.Now().Add(30 * time.Millisecond)})
	start := time.Now()
	expectTrap(t, in, "spin", "deadline")
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the deadline took %v to fire", d)
	}
}

func TestHostImportsAndSignatureChecks(t *testing.T) {
	imp := append(append(name("env"), name("double")...), 0x00, 0x00)
	m := tmod{imports: [][]byte{imp}, fns: []tfn{{params: []ValType{I32}, results: []ValType{I32}, export: "f", body: []byte{0x20, 0, 0x10, 0x00, 0x41, 0x01, 0x6A}}}}
	mod, err := Decode(m.build())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mod.Instantiate(Config{}); !errors.Is(err, ErrImport) {
		t.Errorf("a missing import must be refused, got %v", err)
	}
	bad := HostFunc{Type: FuncType{Params: []ValType{I64}, Results: []ValType{I32}}, Fn: nil}
	if _, err := mod.Instantiate(Config{Imports: map[string]HostFunc{"env.double": bad}}); !errors.Is(err, ErrImport) {
		t.Errorf("an import with the wrong signature must be refused, got %v", err)
	}
	good := HostFunc{Type: FuncType{Params: []ValType{I32}, Results: []ValType{I32}}, Fn: func(in *Instance, a []uint64) ([]uint64, error) {
		return []uint64{a[0] * 2}, nil
	}}
	in, err := mod.Instantiate(Config{Imports: map[string]HostFunc{"env.double": good}})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := in.Call("f", 20); err != nil || r[0] != 41 {
		t.Errorf("host call: %v %v", r, err)
	}
	failing := HostFunc{Type: good.Type, Fn: func(in *Instance, a []uint64) ([]uint64, error) { return nil, errors.New("denied by host") }}
	in, _ = mod.Instantiate(Config{Imports: map[string]HostFunc{"env.double": failing}})
	if _, err := in.Call("f", 1); err == nil || !strings.Contains(err.Error(), "denied by host") {
		t.Errorf("a host error must reach the caller, got %v", err)
	}
}

func TestMalformedModulesAreRefused(t *testing.T) {
	good := tmod{memPages: 1, fns: []tfn{{export: "f", body: []byte{0x01}}}}.build()
	if _, err := Decode(good); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"empty":             {},
		"bad magic":         []byte("\x00asX\x01\x00\x00\x00"),
		"bad version":       []byte("\x00asm\x02\x00\x00\x00"),
		"unknown section":   append([]byte("\x00asm\x01\x00\x00\x00"), 0x2A, 0x00),
		"simd opcode":       tmod{fns: []tfn{{export: "f", body: []byte{0xFD, 0x00}}}}.build(),
		"truncated":         good[:len(good)-3],
		"section size lies": append(append([]byte{}, good[:8]...), 0x01, 0x7F),
	}
	for name, b := range cases {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: should be refused", name)
		}
	}
	// whatever is thrown at the decoder, it must not panic
	for i := 0; i < len(good); i++ {
		for _, v := range []byte{0x00, 0xFF, 0x80, 0x7F} {
			mut := append([]byte{}, good...)
			mut[i] = v
			if m, err := Decode(mut); err == nil {
				if in, err := m.Instantiate(Config{Fuel: 1000}); err == nil && in.HasExport("f") {
					in.Call("f")
				}
			}
		}
	}
}

func TestSnapshotsIsolateRuns(t *testing.T) {
	m := tmod{memPages: 1, data: []byte{7}, fns: []tfn{
		{params: []ValType{I32}, results: []ValType{I32}, export: "swap", body: []byte{
			0x41, 0x00, 0x28, 0x00, 0x00, // old = mem[0]
			0x41, 0x00, 0x20, 0x00, 0x3A, 0x00, 0x00, // mem[0] = arg (store8)
		}},
	}}
	mod, err := Decode(m.build())
	if err != nil {
		t.Fatal(err)
	}
	first, _ := mod.Instantiate(Config{})
	snap := first.Snapshot()
	a, _ := mod.InstantiateFrom(Config{}, snap)
	b, _ := mod.InstantiateFrom(Config{}, snap)
	ra, _ := a.Call("swap", 99)
	rb, _ := b.Call("swap", 55)
	if ra[0]&0xFF != 7 || rb[0]&0xFF != 7 {
		t.Errorf("each run must start from the snapshot (data byte 7): %v %v", ra, rb)
	}
	if again, _ := a.Call("swap", 1); again[0]&0xFF != 99 {
		t.Errorf("one instance keeps its own state across calls, got %v", again)
	}
}

// A real Go program, compiled for WASI, exercises the garbage collector,
// maps, sorting, formatting and floating point inside the interpreter. It runs
// when a Go toolchain is available.
func TestGoProgramRunsUnderWASI(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go toolchain")
	}
	dir := t.TempDir()
	src := `package main

import (
	"fmt"
	"sort"
	"strings"
)

func fib(n int) int {
	if n < 2 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func main() {
	m := map[string]int{"b": 2, "a": 1, "c": 3}
	keys := []string{}
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sum float64
	for i := 1; i <= 100; i++ {
		sum += 1 / float64(i*i)
	}
	var garbage [][]byte
	for i := 0; i < 2000; i++ {
		garbage = append(garbage, make([]byte, 1024))
		if len(garbage) > 50 {
			garbage = garbage[1:]
		}
	}
	fmt.Println(strings.Join(keys, ","), fib(20), 7.5*3.25, uint64(1)<<63, int8(-5)/2)
	fmt.Printf("%.10f %x %q %d\n", sum, 3735928559, "héllo", len(garbage))
}
`
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module prog\ngo 1.21\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644)
	build := exec.Command(goBin, "build", "-o", "prog.wasm", ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "GOFLAGS=")
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("cannot build for wasip1: %v\n%s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(dir, "prog.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	w := NewWASI()
	var out bytes.Buffer
	w.Stdout, w.Stderr = &out, &out
	in, err := m.Instantiate(Config{Fuel: 20_000_000_000, MaxPages: 4096, Imports: w.ImportsFor(m)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = in.Call("_start")
	var ex *ExitError
	if !errors.As(err, &ex) || ex.Code != 0 {
		t.Fatalf("the program should exit with status 0, got %v\n%s", err, out.String())
	}
	want := "a,b,c 6765 24.375 9223372036854775808 -2\n1.6349839002 deadbeef \"héllo\" 50\n"
	if out.String() != want {
		t.Errorf("output differs:\n got %q\nwant %q", out.String(), want)
	}
}

package wasm

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

// testdata/ops.wasm is compiled from testdata/ops.c (a generated file of 137
// small functions covering the numeric instruction set plus a few programs:
// recursion, sorting, memory copies, indirect calls, switches). testdata/ops.expect
// holds what V8 returned for each call, recorded once with testdata/run.js.
// This test replays every call in the interpreter and demands the same answer,
// including the same trap, so the interpreter is checked against an
// independent implementation rather than against itself.

func fmtResult(t ValType, v uint64) string {
	switch t {
	case I32:
		return strconv.FormatUint(uint64(uint32(v)), 16)
	case F32:
		if math.IsNaN(float64(f32of(v))) {
			return "nan"
		}
		return strconv.FormatUint(uint64(uint32(v)), 16)
	case F64:
		if math.IsNaN(f64of(v)) {
			return "nan"
		}
	}
	return strconv.FormatUint(v, 16)
}

func TestAgainstV8(t *testing.T) {
	b, err := os.ReadFile("testdata/ops.wasm")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("testdata/ops.expect")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	in, err := m.Instantiate(Config{Fuel: 1 << 40})
	if err != nil {
		t.Fatal(err)
	}
	snap := in.Snapshot()
	n, bad := 0, 0
	byName := map[string]FuncType{}
	for _, name := range m.Exports(KindFunc) {
		byName[name], _ = m.ExportedFunc(name)
	}
	for sc.Scan() {
		line := sc.Text()
		lhs, want, _ := strings.Cut(line, " = ")
		fields := strings.Fields(lhs)
		name := fields[0]
		ft, ok := byName[name]
		if !ok {
			t.Fatalf("no export %s", name)
		}
		args := make([]uint64, len(ft.Params))
		for i, h := range fields[1:] {
			if h == "nan" {
				args[i] = 0x7fc00000
				if ft.Params[i] == F64 {
					args[i] = 0x7ff8000000000000
				}
				continue
			}
			v, err := strconv.ParseUint(h, 16, 64)
			if err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			args[i] = v
		}
		inst, err := m.InstantiateFrom(Config{Fuel: 1 << 40}, snap) // fresh memory for every call
		if err != nil {
			t.Fatal(err)
		}
		res, err := inst.Call(name, args...)
		got := "trap"
		if err == nil {
			got = fmtResult(ft.Results[0], res[0])
		} else {
			var tr *Trap
			if !errors.As(err, &tr) {
				t.Fatalf("%s: %v", line, err)
			}
		}
		n++
		if got != want {
			bad++
			if bad <= 20 {
				t.Errorf("%s: got %s, V8 says %s", strings.TrimSpace(lhs), got, want)
			}
		}
	}
	if bad > 0 {
		t.Fatalf("%d of %d calls differ from V8", bad, n)
	}
	t.Logf("%d calls agree with V8", n)
	_ = fmt.Sprint
}

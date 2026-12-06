package wasm

import (
	"encoding/binary"
	"fmt"
	"io"
)

// WASI is a deliberately small implementation of wasi_snapshot_preview1: the
// standard streams, arguments, environment, a deterministic clock and random
// source, and nothing else. There is no file system and no network; every
// other function returns ENOSYS. Determinism matters because a plugin's answer
// must not depend on when or where it ran.
type WASI struct {
	Args   []string
	Env    []string // KEY=VALUE
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	clock uint64 // nanoseconds, advanced by sleeps and reads
	rng   uint64
}

// ExitError is returned by a run that called proc_exit.
type ExitError struct{ Code uint32 }

func (e *ExitError) Error() string {
	return fmt.Sprintf("wasm: the module exited with status %d", e.Code)
}

const (
	errnoSuccess = 0
	errnoBadf    = 8
	errnoInval   = 28
	errnoNosys   = 52
)

// NewWASI returns a WASI host with a fixed clock and random seed.
func NewWASI() *WASI {
	return &WASI{clock: 1_700_000_000 * 1_000_000_000, rng: 0x9E3779B97F4A7C15}
}

const wasiModule = "wasi_snapshot_preview1"

// ImportsFor returns host functions for every WASI import the module declares.
// Functions this package does not implement are provided as stubs that
// return ENOSYS, so modules that link a full libc still load.
func (w *WASI) ImportsFor(m *Module) map[string]HostFunc {
	out := map[string]HostFunc{}
	impl := w.functions()
	for _, im := range m.Imports() {
		if im.Module != wasiModule || im.Kind != KindFunc {
			continue
		}
		if h, ok := impl[im.Name]; ok && h.Type.equal(im.Type) {
			out[wasiModule+"."+im.Name] = h
			continue
		}
		n := len(im.Type.Results)
		out[wasiModule+"."+im.Name] = HostFunc{Type: im.Type, Fn: func(in *Instance, args []uint64) ([]uint64, error) {
			res := make([]uint64, n)
			if n > 0 {
				res[0] = errnoNosys
			}
			return res, nil
		}}
	}
	return out
}

func ft(params []ValType, results ...ValType) FuncType {
	return FuncType{Params: params, Results: results}
}

func (w *WASI) functions() map[string]HostFunc {
	i32, i64 := I32, I64
	ret := func(code uint64) ([]uint64, error) { return []uint64{code}, nil }
	pu32 := func(in *Instance, ptr uint32, v uint32) bool {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		return in.WriteMemory(ptr, b[:]) == nil
	}
	pu64 := func(in *Instance, ptr uint32, v uint64) bool {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		return in.WriteMemory(ptr, b[:]) == nil
	}
	strs := func(list []string) (total uint32) {
		for _, s := range list {
			total += uint32(len(s)) + 1
		}
		return
	}
	getStrings := func(list []string) func(in *Instance, a []uint64) ([]uint64, error) {
		return func(in *Instance, a []uint64) ([]uint64, error) {
			ptrs, buf := uint32(a[0]), uint32(a[1])
			for _, s := range list {
				if !pu32(in, ptrs, buf) {
					return ret(errnoInval)
				}
				if in.WriteMemory(buf, append([]byte(s), 0)) != nil {
					return ret(errnoInval)
				}
				ptrs += 4
				buf += uint32(len(s)) + 1
			}
			return ret(errnoSuccess)
		}
	}
	sizes := func(list func() []string) func(in *Instance, a []uint64) ([]uint64, error) {
		return func(in *Instance, a []uint64) ([]uint64, error) {
			l := list()
			if !pu32(in, uint32(a[0]), uint32(len(l))) || !pu32(in, uint32(a[1]), strs(l)) {
				return ret(errnoInval)
			}
			return ret(errnoSuccess)
		}
	}
	m := map[string]HostFunc{
		"args_get":          {ft([]ValType{i32, i32}, i32), getStrings(w.Args)},
		"args_sizes_get":    {ft([]ValType{i32, i32}, i32), sizes(func() []string { return w.Args })},
		"environ_get":       {ft([]ValType{i32, i32}, i32), getStrings(w.Env)},
		"environ_sizes_get": {ft([]ValType{i32, i32}, i32), sizes(func() []string { return w.Env })},
		"clock_res_get": {ft([]ValType{i32, i32}, i32), func(in *Instance, a []uint64) ([]uint64, error) {
			pu64(in, uint32(a[1]), 1000)
			return ret(errnoSuccess)
		}},
		"clock_time_get": {ft([]ValType{i32, i64, i32}, i32), func(in *Instance, a []uint64) ([]uint64, error) {
			w.clock += 1000 // time only moves forward, a microsecond per look
			if !pu64(in, uint32(a[2]), w.clock) {
				return ret(errnoInval)
			}
			return ret(errnoSuccess)
		}},
		"random_get": {ft([]ValType{i32, i32}, i32), func(in *Instance, a []uint64) ([]uint64, error) {
			n := uint32(a[1])
			buf := make([]byte, n)
			for i := range buf {
				w.rng ^= w.rng << 13 // xorshift: fixed seed, so runs repeat
				w.rng ^= w.rng >> 7
				w.rng ^= w.rng << 17
				buf[i] = byte(w.rng)
			}
			if in.WriteMemory(uint32(a[0]), buf) != nil {
				return ret(errnoInval)
			}
			return ret(errnoSuccess)
		}},
		"sched_yield": {ft(nil, i32), func(in *Instance, a []uint64) ([]uint64, error) { return ret(errnoSuccess) }},
		"proc_exit": {ft([]ValType{i32}), func(in *Instance, a []uint64) ([]uint64, error) {
			return nil, &ExitError{Code: uint32(a[0])}
		}},
		"fd_close": {ft([]ValType{i32}, i32), func(in *Instance, a []uint64) ([]uint64, error) {
			if a[0] <= 2 {
				return ret(errnoSuccess)
			}
			return ret(errnoBadf)
		}},
		"fd_fdstat_get": {ft([]ValType{i32, i32}, i32), func(in *Instance, a []uint64) ([]uint64, error) {
			if a[0] > 2 {
				return ret(errnoBadf)
			}
			buf := make([]byte, 24)
			buf[0] = 2 // character device
			if in.WriteMemory(uint32(a[1]), buf) != nil {
				return ret(errnoInval)
			}
			return ret(errnoSuccess)
		}},
		"fd_prestat_get": {ft([]ValType{i32, i32}, i32), func(in *Instance, a []uint64) ([]uint64, error) { return ret(errnoBadf) }},
		"fd_write": {ft([]ValType{i32, i32, i32, i32}, i32), func(in *Instance, a []uint64) ([]uint64, error) {
			var out io.Writer
			switch a[0] {
			case 1:
				out = w.Stdout
			case 2:
				out = w.Stderr
			default:
				return ret(errnoBadf)
			}
			var written uint32
			for i := uint32(0); i < uint32(a[2]); i++ {
				iov, err := in.ReadMemory(uint32(a[1])+i*8, 8)
				if err != nil {
					return ret(errnoInval)
				}
				ptr, n := binary.LittleEndian.Uint32(iov), binary.LittleEndian.Uint32(iov[4:])
				data, err := in.ReadMemory(ptr, n)
				if err != nil {
					return ret(errnoInval)
				}
				if out != nil {
					out.Write(data)
				}
				written += n
			}
			if !pu32(in, uint32(a[3]), written) {
				return ret(errnoInval)
			}
			return ret(errnoSuccess)
		}},
		"fd_read": {ft([]ValType{i32, i32, i32, i32}, i32), func(in *Instance, a []uint64) ([]uint64, error) {
			if a[0] != 0 {
				return ret(errnoBadf)
			}
			var total uint32
			for i := uint32(0); i < uint32(a[2]); i++ {
				iov, err := in.ReadMemory(uint32(a[1])+i*8, 8)
				if err != nil {
					return ret(errnoInval)
				}
				ptr, n := binary.LittleEndian.Uint32(iov), binary.LittleEndian.Uint32(iov[4:])
				if w.Stdin == nil || n == 0 {
					continue
				}
				buf := make([]byte, n)
				got, _ := w.Stdin.Read(buf)
				if got > 0 {
					if in.WriteMemory(ptr, buf[:got]) != nil {
						return ret(errnoInval)
					}
				}
				total += uint32(got)
				if uint32(got) < n {
					break
				}
			}
			if !pu32(in, uint32(a[3]), total) {
				return ret(errnoInval)
			}
			return ret(errnoSuccess)
		}},
		"poll_oneoff": {ft([]ValType{i32, i32, i32, i32}, i32), func(in *Instance, a []uint64) ([]uint64, error) {
			// Nothing ever blocks: every subscription is ready at once, and a
			// sleep moves the fake clock forward by the time it asked for.
			n := uint32(a[2])
			for i := uint32(0); i < n; i++ {
				sub, err := in.ReadMemory(uint32(a[0])+i*48, 48)
				if err != nil {
					return ret(errnoInval)
				}
				if sub[8] == 0 {
					timeout := binary.LittleEndian.Uint64(sub[24:])
					if binary.LittleEndian.Uint16(sub[40:])&1 == 0 {
						w.clock += timeout
					} else if timeout > w.clock {
						w.clock = timeout
					}
				}
				ev := make([]byte, 32)
				copy(ev, sub[:8])
				ev[10] = sub[8]
				if in.WriteMemory(uint32(a[1])+i*32, ev) != nil {
					return ret(errnoInval)
				}
			}
			if !pu32(in, uint32(a[3]), n) {
				return ret(errnoInval)
			}
			return ret(errnoSuccess)
		}},
	}
	return m
}

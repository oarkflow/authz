package fabric

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/oarkflow/authz/pkg/fabric/wasm"
)

// The wasm runtime. A module is decoded and checked once, initialized once
// (its `_initialize` export, if any, runs then), and the resulting state is
// snapshotted. Every evaluation starts from a fresh copy of that snapshot, so
// one request can never see what another left behind, and it runs under the
// plugin's fuel and memory limits.
//
// The ABI is two exports and a convention:
//
//	memory                       the module's linear memory
//	alloc(size i32) -> i32       returns a pointer to size writable bytes
//	eval(ptr i32, len i32) -> i64
//	                             reads the request (BCL text) at ptr..ptr+len
//	                             and returns the answer (BCL text) as
//	                             (answer_ptr << 32) | answer_len
//
// A module may import wasi_snapshot_preview1 (the host provides the standard
// streams, a fixed clock and a seeded random source, nothing else); it may not
// import anything else.
type wasmRunner struct {
	spec PluginSpec
	mod  *wasm.Module

	once    sync.Once
	snap    *wasm.Snapshot
	initErr error
}

func newWasmRunner(spec PluginSpec, module []byte) (*wasmRunner, error) {
	mod, err := wasm.Decode(module)
	if err != nil {
		return nil, err
	}
	for _, im := range mod.Imports() {
		if im.Module != "wasi_snapshot_preview1" || im.Kind != wasm.KindFunc {
			return nil, fmt.Errorf("the module imports %s.%s, which the host does not provide (only wasi_snapshot_preview1 functions are available)", im.Module, im.Name)
		}
	}
	alloc, ok := mod.ExportedFunc("alloc")
	if !ok || len(alloc.Params) != 1 || alloc.Params[0] != wasm.I32 || len(alloc.Results) != 1 || alloc.Results[0] != wasm.I32 {
		return nil, fmt.Errorf("the module must export alloc(i32) -> i32")
	}
	ev, ok := mod.ExportedFunc("eval")
	if !ok || len(ev.Params) != 2 || ev.Params[0] != wasm.I32 || ev.Params[1] != wasm.I32 || len(ev.Results) != 1 || ev.Results[0] != wasm.I64 {
		return nil, fmt.Errorf("the module must export eval(i32, i32) -> i64")
	}
	hasMem := false
	for _, n := range mod.Exports(wasm.KindMemory) {
		if n == "memory" {
			hasMem = true
		}
	}
	if !hasMem {
		return nil, fmt.Errorf("the module must export its memory as \"memory\"")
	}
	return &wasmRunner{spec: spec, mod: mod}, nil
}

func (r *wasmRunner) config() wasm.Config {
	cfg := wasm.Config{Fuel: r.spec.Fuel}
	if r.spec.MemoryPages > 0 {
		cfg.MaxPages = uint32(r.spec.MemoryPages)
	}
	return cfg
}

// tail keeps the last bytes written to it, for error messages.
type tail struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > 512 {
		t.buf = t.buf[len(t.buf)-512:]
	}
	t.mu.Unlock()
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

func (r *wasmRunner) init() {
	cfg := r.config()
	cfg.Fuel = max(cfg.Fuel, 200_000_000) // initialization of a runtime can be heavy; it happens once
	w := wasm.NewWASI()
	w.Args = []string{r.spec.Name}
	cfg.Imports = w.ImportsFor(r.mod)
	inst, err := r.mod.Instantiate(cfg)
	if err != nil {
		r.initErr = err
		return
	}
	if inst.HasExport("_initialize") {
		if _, err := inst.Call("_initialize"); err != nil {
			r.initErr = fmt.Errorf("_initialize: %w", err)
			return
		}
	}
	r.snap = inst.Snapshot()
}

func (r *wasmRunner) call(ctx context.Context, input []byte) ([]byte, error) {
	r.once.Do(r.init)
	if r.initErr != nil {
		return nil, r.initErr
	}
	cfg := r.config()
	log := &tail{}
	w := wasm.NewWASI()
	w.Args = []string{r.spec.Name}
	w.Stdout, w.Stderr = log, log
	cfg.Imports = w.ImportsFor(r.mod)
	if dl, ok := ctx.Deadline(); ok {
		cfg.Deadline = dl
	}
	inst, err := r.mod.InstantiateFrom(cfg, r.snap)
	if err != nil {
		return nil, err
	}
	wrap := func(err error) error {
		if s := log.String(); s != "" {
			return fmt.Errorf("%w (the plugin wrote: %s)", err, s)
		}
		return err
	}
	res, err := inst.Call("alloc", uint64(len(input)))
	if err != nil {
		return nil, wrap(err)
	}
	ptr := uint32(res[0])
	if err := inst.WriteMemory(ptr, input); err != nil {
		return nil, fmt.Errorf("alloc returned a bad pointer: %w", err)
	}
	res, err = inst.Call("eval", uint64(ptr), uint64(len(input)))
	if err != nil {
		return nil, wrap(err)
	}
	outPtr, outLen := uint32(res[0]>>32), uint32(res[0])
	if outLen > maxPluginOutput {
		return nil, fmt.Errorf("the answer is larger than 1 MiB")
	}
	out, err := inst.ReadMemory(outPtr, outLen)
	if err != nil {
		return nil, fmt.Errorf("eval returned a bad answer pointer: %w", err)
	}
	return out, nil
}

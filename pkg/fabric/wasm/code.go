package wasm

import "fmt"

const (
	maxLocals = 50000
	maxInstrs = 4 << 20
)

// blockArity reads a block type and returns its parameter and result counts.
func (m *Module) blockArity(r *reader) (np, nr uint32, err error) {
	c, err := r.byte()
	if err != nil {
		return 0, 0, err
	}
	switch {
	case c == 0x40:
		return 0, 0, nil
	case ValType(c) == I32 || ValType(c) == I64 || ValType(c) == F32 || ValType(c) == F64 ||
		ValType(c) == FuncRef || ValType(c) == ExternRef:
		return 0, 1, nil
	}
	r.pos--
	idx, err := r.s64(33)
	if err != nil {
		return 0, 0, err
	}
	if idx < 0 || int(idx) >= len(m.types) {
		return 0, 0, fmt.Errorf("%w: block type out of range", ErrMalformed)
	}
	t := m.types[idx]
	return uint32(len(t.Params)), uint32(len(t.Results)), nil
}

func (m *Module) decodeFunc(r *reader, typeIdx uint32) (funcDef, error) {
	fd := funcDef{typeIdx: typeIdx}
	groups, err := r.u32()
	if err != nil {
		return fd, err
	}
	for i := uint32(0); i < groups; i++ {
		c, err := r.u32()
		if err != nil {
			return fd, err
		}
		if _, err := r.valType(); err != nil {
			return fd, err
		}
		fd.nlocals += int(c)
		if fd.nlocals > maxLocals {
			return fd, fmt.Errorf("%w: too many locals", ErrMalformed)
		}
	}
	var ctl []int // indexes of open block, loop and if instructions
	emit := func(in instr) int {
		fd.code = append(fd.code, in)
		return len(fd.code) - 1
	}
	for {
		if len(fd.code) > maxInstrs {
			return fd, fmt.Errorf("%w: function too large", ErrMalformed)
		}
		opb, err := r.byte()
		if err != nil {
			return fd, err
		}
		op := uint16(opb)
		switch {
		case op == 0x02 || op == 0x03 || op == 0x04:
			np, nr, err := m.blockArity(r)
			if err != nil {
				return fd, err
			}
			ctl = append(ctl, emit(instr{op: op, arg: np, res: nr, end: -1, els: -1}))
		case op == 0x05:
			if len(ctl) == 0 || fd.code[ctl[len(ctl)-1]].op != 0x04 {
				return fd, fmt.Errorf("%w: else without if", ErrMalformed)
			}
			top := ctl[len(ctl)-1]
			fd.code[top].els = int32(emit(instr{op: 0x05, end: -1, els: -1}))
		case op == 0x0B:
			pc := emit(instr{op: 0x0B, end: -1, els: -1})
			if len(ctl) == 0 {
				fd.bound = len(fd.code) + int(fd.nlocals) + 64
				return fd, nil
			}
			top := ctl[len(ctl)-1]
			ctl = ctl[:len(ctl)-1]
			fd.code[top].end = int32(pc)
			if e := fd.code[top].els; e >= 0 {
				fd.code[e].end = int32(pc)
			}
		case op == 0x0C || op == 0x0D || op == 0x10 || (op >= 0x20 && op <= 0x26) || op == 0xD2:
			v, err := r.u32()
			if err != nil {
				return fd, err
			}
			emit(instr{op: op, arg: v})
		case op == 0x0E:
			n, err := r.u32()
			if err != nil {
				return fd, err
			}
			if n > 1<<20 {
				return fd, fmt.Errorf("%w: br_table too large", ErrMalformed)
			}
			tbl := make([]uint32, 0, n+1)
			for i := uint32(0); i <= n; i++ {
				v, err := r.u32()
				if err != nil {
					return fd, err
				}
				tbl = append(tbl, v)
			}
			fd.tables = append(fd.tables, tbl)
			emit(instr{op: op, arg: uint32(len(fd.tables) - 1)})
		case op == 0x11:
			t, err := r.u32()
			if err != nil {
				return fd, err
			}
			tab, err := r.u32()
			if err != nil {
				return fd, err
			}
			if int(t) >= len(m.types) {
				return fd, fmt.Errorf("%w: call_indirect type out of range", ErrMalformed)
			}
			emit(instr{op: op, arg: t, imm: uint64(tab)})
		case op == 0x00 || op == 0x01 || op == 0x0F || op == 0x1A || op == 0x1B || op == 0xD1:
			emit(instr{op: op})
		case op == 0x1C: // select with types
			c, err := r.u32()
			if err != nil {
				return fd, err
			}
			for i := uint32(0); i < c; i++ {
				if _, err := r.valType(); err != nil {
					return fd, err
				}
			}
			emit(instr{op: 0x1B})
		case op >= 0x28 && op <= 0x3E:
			if _, err := r.u32(); err != nil { // alignment hint
				return fd, err
			}
			off, err := r.u32()
			if err != nil {
				return fd, err
			}
			emit(instr{op: op, imm: uint64(off)})
		case op == 0x3F || op == 0x40:
			if _, err := r.byte(); err != nil {
				return fd, err
			}
			emit(instr{op: op})
		case op == 0x41:
			v, err := r.s64(32)
			if err != nil {
				return fd, err
			}
			emit(instr{op: op, imm: uint64(uint32(int32(v)))})
		case op == 0x42:
			v, err := r.s64(64)
			if err != nil {
				return fd, err
			}
			emit(instr{op: op, imm: uint64(v)})
		case op == 0x43:
			b, err := r.bytes(4)
			if err != nil {
				return fd, err
			}
			emit(instr{op: op, imm: uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24})
		case op == 0x44:
			b, err := r.bytes(8)
			if err != nil {
				return fd, err
			}
			var v uint64
			for i := 7; i >= 0; i-- {
				v = v<<8 | uint64(b[i])
			}
			emit(instr{op: op, imm: v})
		case op == 0xD0:
			if _, err := r.byte(); err != nil {
				return fd, err
			}
			emit(instr{op: op})
		case op >= 0x45 && op <= 0xC4:
			emit(instr{op: op})
		case op == 0xFC:
			sub, err := r.u32()
			if err != nil {
				return fd, err
			}
			in := instr{op: 0x100 + uint16(sub)}
			switch {
			case sub <= 7:
			case sub == 8: // memory.init data, mem
				if in.arg, err = r.u32(); err != nil {
					return fd, err
				}
				if _, err = r.byte(); err != nil {
					return fd, err
				}
			case sub == 9 || sub == 13 || sub == 15 || sub == 16 || sub == 17:
				if in.arg, err = r.u32(); err != nil {
					return fd, err
				}
			case sub == 10:
				if _, err = r.bytes(2); err != nil {
					return fd, err
				}
			case sub == 11:
				if _, err = r.byte(); err != nil {
					return fd, err
				}
			case sub == 12 || sub == 14: // table.init elem table / table.copy dst src
				if in.arg, err = r.u32(); err != nil {
					return fd, err
				}
				t, err := r.u32()
				if err != nil {
					return fd, err
				}
				in.imm = uint64(t)
			default:
				return fd, fmt.Errorf("%w: unsupported opcode 0xfc 0x%x", ErrMalformed, sub)
			}
			emit(in)
		default:
			return fd, fmt.Errorf("%w: unsupported opcode 0x%02x (SIMD, threads and other proposals are not supported)", ErrMalformed, opb)
		}
	}
}

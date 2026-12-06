package wasm

import (
	"math"
	"math/bits"
	"time"
)

func f32of(v uint64) float32 { return math.Float32frombits(uint32(v)) }
func f64of(v uint64) float64 { return math.Float64frombits(v) }
func bf32(f float32) uint64  { return uint64(math.Float32bits(f)) }
func bf64(f float64) uint64  { return math.Float64bits(f) }

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

func fmin(a, b float64) float64 {
	switch {
	case math.IsNaN(a) || math.IsNaN(b):
		return math.NaN()
	case a == 0 && b == 0:
		if math.Signbit(a) {
			return a
		}
		return b
	case a < b:
		return a
	}
	return b
}

func fmax(a, b float64) float64 {
	switch {
	case math.IsNaN(a) || math.IsNaN(b):
		return math.NaN()
	case a == 0 && b == 0:
		if math.Signbit(a) {
			return b
		}
		return a
	case a > b:
		return a
	}
	return b
}

// truncation to integers: the trapping and the saturating forms

func truncS32(f float64) uint64 {
	if math.IsNaN(f) {
		trap("invalid conversion to integer")
	}
	t := math.Trunc(f)
	if t < -2147483648 || t > 2147483647 {
		trap("integer overflow")
	}
	return uint64(uint32(int32(t)))
}

func truncU32(f float64) uint64 {
	if math.IsNaN(f) {
		trap("invalid conversion to integer")
	}
	t := math.Trunc(f)
	if t < 0 || t > 4294967295 {
		trap("integer overflow")
	}
	return uint64(uint32(t))
}

func truncS64(f float64) uint64 {
	if math.IsNaN(f) {
		trap("invalid conversion to integer")
	}
	t := math.Trunc(f)
	if t < -0x1p63 || t >= 0x1p63 {
		trap("integer overflow")
	}
	return uint64(int64(t))
}

func truncU64(f float64) uint64 {
	if math.IsNaN(f) {
		trap("invalid conversion to integer")
	}
	t := math.Trunc(f)
	if t < 0 || t >= 0x1p64 {
		trap("integer overflow")
	}
	return uint64(t)
}

func satS32(f float64) uint64 {
	switch {
	case math.IsNaN(f):
		return 0
	case f <= -2147483648:
		return uint64(uint32(math.MinInt32 & 0xFFFFFFFF))
	case f >= 2147483647:
		return math.MaxInt32
	}
	return uint64(uint32(int32(f)))
}

func satU32(f float64) uint64 {
	switch {
	case math.IsNaN(f) || f <= 0:
		return 0
	case f >= 4294967295:
		return math.MaxUint32
	}
	return uint64(uint32(f))
}

func satS64(f float64) uint64 {
	switch {
	case math.IsNaN(f):
		return 0
	case f <= -0x1p63:
		return 1 << 63
	case f >= 0x1p63:
		return math.MaxInt64
	}
	return uint64(int64(f))
}

func satU64(f float64) uint64 {
	switch {
	case math.IsNaN(f) || f <= 0:
		return 0
	case f >= 0x1p64:
		return math.MaxUint64
	}
	return uint64(f)
}

// ea computes an effective address and checks that n bytes fit.
func (in *Instance) ea(base, off uint64, n int) int {
	a := uint64(uint32(base)) + off
	if a+uint64(n) > uint64(len(in.mem)) {
		trap("memory access out of bounds")
	}
	return int(a)
}

func (in *Instance) grow(delta uint32) uint64 {
	old := uint32(len(in.mem) / pageSize)
	if uint64(old)+uint64(delta) > uint64(in.maxPages) {
		return math.MaxUint32
	}
	if delta > 0 {
		in.mem = append(in.mem, make([]byte, int(delta)*pageSize)...)
	}
	return uint64(old)
}

// run executes one defined function. Its arguments are the top of the value
// stack; its results replace them.
func (in *Instance) run(f *funcDef) {
	ft := &in.m.types[f.typeIdx]
	np, nres := len(ft.Params), len(ft.Results)
	base := in.sp - np
	if base < 0 {
		trap("stack underflow")
	}
	top := base + np + f.nlocals
	in.ensure(top + f.bound)
	st := in.stack
	for i := base + np; i < top; i++ {
		st[i] = 0
	}
	sp := top
	lb := len(in.labels)
	in.labels = append(in.labels, label{cont: int32(len(f.code)), height: int32(top), arity: int32(nres)})
	code := f.code
	pc := 0
	hasDeadline := !in.cfg.Deadline.IsZero()

	// branch to the label depth levels up; returns false when that leaves the function
	br := func(depth uint32) bool {
		idx := len(in.labels) - 1 - int(depth)
		if idx < lb {
			trap("branch out of range")
		}
		l := in.labels[idx]
		a := int(l.arity)
		if a > 0 {
			copy(st[l.height:], st[sp-a:sp])
		}
		sp = int(l.height) + a
		if l.loop {
			in.labels = in.labels[:idx+1]
			pc = int(l.cont)
			return true
		}
		in.labels = in.labels[:idx]
		pc = int(l.cont)
		return idx != lb
	}
	finish := func() {
		if nres > 0 {
			copy(st[base:], st[sp-nres:sp])
		}
		in.sp = base + nres
		in.labels = in.labels[:lb]
	}

	for {
		if in.fuel == 0 {
			trap("out of fuel (the plugin ran too many instructions)")
		}
		in.fuel--
		if hasDeadline {
			in.tick++
			if in.tick&0xFFF == 0 && time.Now().After(in.cfg.Deadline) {
				trap("deadline exceeded")
			}
		}
		ins := &code[pc]
		pc++
		switch ins.op {
		case 0x00:
			trap("unreachable executed")
		case 0x01:
		case 0x02: // block
			in.labels = append(in.labels, label{cont: ins.end + 1, height: int32(sp) - int32(ins.arg), arity: int32(ins.res)})
		case 0x03: // loop
			in.labels = append(in.labels, label{cont: int32(pc), height: int32(sp) - int32(ins.arg), arity: int32(ins.arg), loop: true})
		case 0x04: // if
			sp--
			c := uint32(st[sp])
			in.labels = append(in.labels, label{cont: ins.end + 1, height: int32(sp) - int32(ins.arg), arity: int32(ins.res)})
			if c == 0 {
				if ins.els >= 0 {
					pc = int(ins.els) + 1
				} else {
					pc = int(ins.end) // the end instruction pops the label
				}
			}
		case 0x05: // else, reached at the end of the then branch
			pc = int(ins.end)
		case 0x0B: // end
			in.labels = in.labels[:len(in.labels)-1]
			if len(in.labels) == lb {
				finish()
				return
			}
		case 0x0C:
			if !br(ins.arg) {
				finish()
				return
			}
		case 0x0D:
			sp--
			if uint32(st[sp]) != 0 {
				if !br(ins.arg) {
					finish()
					return
				}
			}
		case 0x0E:
			sp--
			i := uint32(st[sp])
			tbl := f.tables[ins.arg]
			d := tbl[len(tbl)-1]
			if int(i) < len(tbl)-1 {
				d = tbl[i]
			}
			if !br(d) {
				finish()
				return
			}
		case 0x0F: // return
			if !br(uint32(len(in.labels) - 1 - lb)) {
				finish()
				return
			}
		case 0x10, 0x11:
			idx := ins.arg
			if ins.op == 0x11 {
				sp--
				i := uint32(st[sp])
				tab := in.tables[ins.imm]
				if int(i) >= len(tab) {
					trap("undefined element")
				}
				fi := tab[i]
				if fi < 0 {
					trap("uninitialized element")
				}
				if !in.m.funcType(uint32(fi)).equal(in.m.types[ins.arg]) {
					trap("indirect call type mismatch")
				}
				idx = uint32(fi)
			}
			in.sp = sp
			in.invoke(idx)
			sp, st = in.sp, in.stack
		case 0x1A:
			sp--
		case 0x1B:
			sp -= 2
			if uint32(st[sp+1]) == 0 {
				st[sp-1] = st[sp]
			}
		case 0x20:
			st[sp] = st[base+int(ins.arg)]
			sp++
		case 0x21:
			sp--
			st[base+int(ins.arg)] = st[sp]
		case 0x22:
			st[base+int(ins.arg)] = st[sp-1]
		case 0x23:
			st[sp] = in.globals[ins.arg]
			sp++
		case 0x24:
			sp--
			in.globals[ins.arg] = st[sp]
		case 0x25: // table.get
			tab := in.tables[ins.arg]
			i := uint32(st[sp-1])
			if int(i) >= len(tab) {
				trap("table index out of bounds")
			}
			st[sp-1] = uint64(int64(tab[i]) + 1)
		case 0x26: // table.set
			sp -= 2
			tab := in.tables[ins.arg]
			i := uint32(st[sp])
			if int(i) >= len(tab) {
				trap("table index out of bounds")
			}
			tab[i] = int32(int64(st[sp+1]) - 1)

		// loads
		case 0x28:
			a := in.ea(st[sp-1], ins.imm, 4)
			st[sp-1] = uint64(uint32(in.mem[a]) | uint32(in.mem[a+1])<<8 | uint32(in.mem[a+2])<<16 | uint32(in.mem[a+3])<<24)
		case 0x29, 0x2B:
			a := in.ea(st[sp-1], ins.imm, 8)
			m := in.mem[a : a+8]
			st[sp-1] = uint64(m[0]) | uint64(m[1])<<8 | uint64(m[2])<<16 | uint64(m[3])<<24 |
				uint64(m[4])<<32 | uint64(m[5])<<40 | uint64(m[6])<<48 | uint64(m[7])<<56
		case 0x2A:
			a := in.ea(st[sp-1], ins.imm, 4)
			st[sp-1] = uint64(uint32(in.mem[a]) | uint32(in.mem[a+1])<<8 | uint32(in.mem[a+2])<<16 | uint32(in.mem[a+3])<<24)
		case 0x2C:
			a := in.ea(st[sp-1], ins.imm, 1)
			st[sp-1] = uint64(uint32(int32(int8(in.mem[a]))))
		case 0x2D:
			a := in.ea(st[sp-1], ins.imm, 1)
			st[sp-1] = uint64(in.mem[a])
		case 0x2E:
			a := in.ea(st[sp-1], ins.imm, 2)
			st[sp-1] = uint64(uint32(int32(int16(uint16(in.mem[a]) | uint16(in.mem[a+1])<<8))))
		case 0x2F:
			a := in.ea(st[sp-1], ins.imm, 2)
			st[sp-1] = uint64(uint16(in.mem[a]) | uint16(in.mem[a+1])<<8)
		case 0x30:
			a := in.ea(st[sp-1], ins.imm, 1)
			st[sp-1] = uint64(int64(int8(in.mem[a])))
		case 0x31:
			a := in.ea(st[sp-1], ins.imm, 1)
			st[sp-1] = uint64(in.mem[a])
		case 0x32:
			a := in.ea(st[sp-1], ins.imm, 2)
			st[sp-1] = uint64(int64(int16(uint16(in.mem[a]) | uint16(in.mem[a+1])<<8)))
		case 0x33:
			a := in.ea(st[sp-1], ins.imm, 2)
			st[sp-1] = uint64(uint16(in.mem[a]) | uint16(in.mem[a+1])<<8)
		case 0x34:
			a := in.ea(st[sp-1], ins.imm, 4)
			st[sp-1] = uint64(int64(int32(uint32(in.mem[a]) | uint32(in.mem[a+1])<<8 | uint32(in.mem[a+2])<<16 | uint32(in.mem[a+3])<<24)))
		case 0x35:
			a := in.ea(st[sp-1], ins.imm, 4)
			st[sp-1] = uint64(uint32(in.mem[a]) | uint32(in.mem[a+1])<<8 | uint32(in.mem[a+2])<<16 | uint32(in.mem[a+3])<<24)

		// stores
		case 0x36, 0x38, 0x3E:
			sp -= 2
			a := in.ea(st[sp], ins.imm, 4)
			v := st[sp+1]
			in.mem[a], in.mem[a+1], in.mem[a+2], in.mem[a+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
		case 0x37, 0x39:
			sp -= 2
			a := in.ea(st[sp], ins.imm, 8)
			v := st[sp+1]
			m := in.mem[a : a+8]
			m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24), byte(v>>32), byte(v>>40), byte(v>>48), byte(v>>56)
		case 0x3A, 0x3C:
			sp -= 2
			a := in.ea(st[sp], ins.imm, 1)
			in.mem[a] = byte(st[sp+1])
		case 0x3B, 0x3D:
			sp -= 2
			a := in.ea(st[sp], ins.imm, 2)
			v := st[sp+1]
			in.mem[a], in.mem[a+1] = byte(v), byte(v>>8)
		case 0x3F:
			st[sp] = uint64(len(in.mem) / pageSize)
			sp++
		case 0x40:
			st[sp-1] = in.grow(uint32(st[sp-1]))

		// constants
		case 0x41, 0x42, 0x43, 0x44:
			st[sp] = ins.imm
			sp++

		// i32 comparisons
		case 0x45:
			st[sp-1] = b2u(uint32(st[sp-1]) == 0)
		case 0x46:
			sp--
			st[sp-1] = b2u(uint32(st[sp-1]) == uint32(st[sp]))
		case 0x47:
			sp--
			st[sp-1] = b2u(uint32(st[sp-1]) != uint32(st[sp]))
		case 0x48:
			sp--
			st[sp-1] = b2u(int32(st[sp-1]) < int32(st[sp]))
		case 0x49:
			sp--
			st[sp-1] = b2u(uint32(st[sp-1]) < uint32(st[sp]))
		case 0x4A:
			sp--
			st[sp-1] = b2u(int32(st[sp-1]) > int32(st[sp]))
		case 0x4B:
			sp--
			st[sp-1] = b2u(uint32(st[sp-1]) > uint32(st[sp]))
		case 0x4C:
			sp--
			st[sp-1] = b2u(int32(st[sp-1]) <= int32(st[sp]))
		case 0x4D:
			sp--
			st[sp-1] = b2u(uint32(st[sp-1]) <= uint32(st[sp]))
		case 0x4E:
			sp--
			st[sp-1] = b2u(int32(st[sp-1]) >= int32(st[sp]))
		case 0x4F:
			sp--
			st[sp-1] = b2u(uint32(st[sp-1]) >= uint32(st[sp]))

		// i64 comparisons
		case 0x50:
			st[sp-1] = b2u(st[sp-1] == 0)
		case 0x51:
			sp--
			st[sp-1] = b2u(st[sp-1] == st[sp])
		case 0x52:
			sp--
			st[sp-1] = b2u(st[sp-1] != st[sp])
		case 0x53:
			sp--
			st[sp-1] = b2u(int64(st[sp-1]) < int64(st[sp]))
		case 0x54:
			sp--
			st[sp-1] = b2u(st[sp-1] < st[sp])
		case 0x55:
			sp--
			st[sp-1] = b2u(int64(st[sp-1]) > int64(st[sp]))
		case 0x56:
			sp--
			st[sp-1] = b2u(st[sp-1] > st[sp])
		case 0x57:
			sp--
			st[sp-1] = b2u(int64(st[sp-1]) <= int64(st[sp]))
		case 0x58:
			sp--
			st[sp-1] = b2u(st[sp-1] <= st[sp])
		case 0x59:
			sp--
			st[sp-1] = b2u(int64(st[sp-1]) >= int64(st[sp]))
		case 0x5A:
			sp--
			st[sp-1] = b2u(st[sp-1] >= st[sp])

		// float comparisons
		case 0x5B:
			sp--
			st[sp-1] = b2u(f32of(st[sp-1]) == f32of(st[sp]))
		case 0x5C:
			sp--
			st[sp-1] = b2u(f32of(st[sp-1]) != f32of(st[sp]))
		case 0x5D:
			sp--
			st[sp-1] = b2u(f32of(st[sp-1]) < f32of(st[sp]))
		case 0x5E:
			sp--
			st[sp-1] = b2u(f32of(st[sp-1]) > f32of(st[sp]))
		case 0x5F:
			sp--
			st[sp-1] = b2u(f32of(st[sp-1]) <= f32of(st[sp]))
		case 0x60:
			sp--
			st[sp-1] = b2u(f32of(st[sp-1]) >= f32of(st[sp]))
		case 0x61:
			sp--
			st[sp-1] = b2u(f64of(st[sp-1]) == f64of(st[sp]))
		case 0x62:
			sp--
			st[sp-1] = b2u(f64of(st[sp-1]) != f64of(st[sp]))
		case 0x63:
			sp--
			st[sp-1] = b2u(f64of(st[sp-1]) < f64of(st[sp]))
		case 0x64:
			sp--
			st[sp-1] = b2u(f64of(st[sp-1]) > f64of(st[sp]))
		case 0x65:
			sp--
			st[sp-1] = b2u(f64of(st[sp-1]) <= f64of(st[sp]))
		case 0x66:
			sp--
			st[sp-1] = b2u(f64of(st[sp-1]) >= f64of(st[sp]))

		// i32 arithmetic
		case 0x67:
			st[sp-1] = uint64(bits.LeadingZeros32(uint32(st[sp-1])))
		case 0x68:
			st[sp-1] = uint64(bits.TrailingZeros32(uint32(st[sp-1])))
		case 0x69:
			st[sp-1] = uint64(bits.OnesCount32(uint32(st[sp-1])))
		case 0x6A:
			sp--
			st[sp-1] = uint64(uint32(st[sp-1]) + uint32(st[sp]))
		case 0x6B:
			sp--
			st[sp-1] = uint64(uint32(st[sp-1]) - uint32(st[sp]))
		case 0x6C:
			sp--
			st[sp-1] = uint64(uint32(st[sp-1]) * uint32(st[sp]))
		case 0x6D:
			sp--
			a, b := int32(st[sp-1]), int32(st[sp])
			if b == 0 {
				trap("integer divide by zero")
			}
			if a == math.MinInt32 && b == -1 {
				trap("integer overflow")
			}
			st[sp-1] = uint64(uint32(a / b))
		case 0x6E:
			sp--
			a, b := uint32(st[sp-1]), uint32(st[sp])
			if b == 0 {
				trap("integer divide by zero")
			}
			st[sp-1] = uint64(a / b)
		case 0x6F:
			sp--
			a, b := int32(st[sp-1]), int32(st[sp])
			if b == 0 {
				trap("integer divide by zero")
			}
			if b == -1 {
				st[sp-1] = 0
			} else {
				st[sp-1] = uint64(uint32(a % b))
			}
		case 0x70:
			sp--
			a, b := uint32(st[sp-1]), uint32(st[sp])
			if b == 0 {
				trap("integer divide by zero")
			}
			st[sp-1] = uint64(a % b)
		case 0x71:
			sp--
			st[sp-1] = uint64(uint32(st[sp-1]) & uint32(st[sp]))
		case 0x72:
			sp--
			st[sp-1] = uint64(uint32(st[sp-1]) | uint32(st[sp]))
		case 0x73:
			sp--
			st[sp-1] = uint64(uint32(st[sp-1]) ^ uint32(st[sp]))
		case 0x74:
			sp--
			st[sp-1] = uint64(uint32(st[sp-1]) << (uint32(st[sp]) & 31))
		case 0x75:
			sp--
			st[sp-1] = uint64(uint32(int32(st[sp-1]) >> (uint32(st[sp]) & 31)))
		case 0x76:
			sp--
			st[sp-1] = uint64(uint32(st[sp-1]) >> (uint32(st[sp]) & 31))
		case 0x77:
			sp--
			st[sp-1] = uint64(bits.RotateLeft32(uint32(st[sp-1]), int(uint32(st[sp])&31)))
		case 0x78:
			sp--
			st[sp-1] = uint64(bits.RotateLeft32(uint32(st[sp-1]), -int(uint32(st[sp])&31)))

		// i64 arithmetic
		case 0x79:
			st[sp-1] = uint64(bits.LeadingZeros64(st[sp-1]))
		case 0x7A:
			st[sp-1] = uint64(bits.TrailingZeros64(st[sp-1]))
		case 0x7B:
			st[sp-1] = uint64(bits.OnesCount64(st[sp-1]))
		case 0x7C:
			sp--
			st[sp-1] += st[sp]
		case 0x7D:
			sp--
			st[sp-1] -= st[sp]
		case 0x7E:
			sp--
			st[sp-1] *= st[sp]
		case 0x7F:
			sp--
			a, b := int64(st[sp-1]), int64(st[sp])
			if b == 0 {
				trap("integer divide by zero")
			}
			if a == math.MinInt64 && b == -1 {
				trap("integer overflow")
			}
			st[sp-1] = uint64(a / b)
		case 0x80:
			sp--
			if st[sp] == 0 {
				trap("integer divide by zero")
			}
			st[sp-1] /= st[sp]
		case 0x81:
			sp--
			a, b := int64(st[sp-1]), int64(st[sp])
			if b == 0 {
				trap("integer divide by zero")
			}
			if b == -1 {
				st[sp-1] = 0
			} else {
				st[sp-1] = uint64(a % b)
			}
		case 0x82:
			sp--
			if st[sp] == 0 {
				trap("integer divide by zero")
			}
			st[sp-1] %= st[sp]
		case 0x83:
			sp--
			st[sp-1] &= st[sp]
		case 0x84:
			sp--
			st[sp-1] |= st[sp]
		case 0x85:
			sp--
			st[sp-1] ^= st[sp]
		case 0x86:
			sp--
			st[sp-1] <<= st[sp] & 63
		case 0x87:
			sp--
			st[sp-1] = uint64(int64(st[sp-1]) >> (st[sp] & 63))
		case 0x88:
			sp--
			st[sp-1] >>= st[sp] & 63
		case 0x89:
			sp--
			st[sp-1] = bits.RotateLeft64(st[sp-1], int(st[sp]&63))
		case 0x8A:
			sp--
			st[sp-1] = bits.RotateLeft64(st[sp-1], -int(st[sp]&63))

		// f32 arithmetic
		case 0x8B:
			st[sp-1] = uint64(uint32(st[sp-1]) &^ (1 << 31))
		case 0x8C:
			st[sp-1] = uint64(uint32(st[sp-1]) ^ (1 << 31))
		case 0x8D:
			st[sp-1] = bf32(float32(math.Ceil(float64(f32of(st[sp-1])))))
		case 0x8E:
			st[sp-1] = bf32(float32(math.Floor(float64(f32of(st[sp-1])))))
		case 0x8F:
			st[sp-1] = bf32(float32(math.Trunc(float64(f32of(st[sp-1])))))
		case 0x90:
			st[sp-1] = bf32(float32(math.RoundToEven(float64(f32of(st[sp-1])))))
		case 0x91:
			st[sp-1] = bf32(float32(math.Sqrt(float64(f32of(st[sp-1])))))
		case 0x92:
			sp--
			st[sp-1] = bf32(f32of(st[sp-1]) + f32of(st[sp]))
		case 0x93:
			sp--
			st[sp-1] = bf32(f32of(st[sp-1]) - f32of(st[sp]))
		case 0x94:
			sp--
			st[sp-1] = bf32(f32of(st[sp-1]) * f32of(st[sp]))
		case 0x95:
			sp--
			st[sp-1] = bf32(f32of(st[sp-1]) / f32of(st[sp]))
		case 0x96:
			sp--
			st[sp-1] = bf32(float32(fmin(float64(f32of(st[sp-1])), float64(f32of(st[sp])))))
		case 0x97:
			sp--
			st[sp-1] = bf32(float32(fmax(float64(f32of(st[sp-1])), float64(f32of(st[sp])))))
		case 0x98:
			sp--
			st[sp-1] = uint64(uint32(st[sp-1])&^(1<<31) | uint32(st[sp])&(1<<31))

		// f64 arithmetic
		case 0x99:
			st[sp-1] &^= 1 << 63
		case 0x9A:
			st[sp-1] ^= 1 << 63
		case 0x9B:
			st[sp-1] = bf64(math.Ceil(f64of(st[sp-1])))
		case 0x9C:
			st[sp-1] = bf64(math.Floor(f64of(st[sp-1])))
		case 0x9D:
			st[sp-1] = bf64(math.Trunc(f64of(st[sp-1])))
		case 0x9E:
			st[sp-1] = bf64(math.RoundToEven(f64of(st[sp-1])))
		case 0x9F:
			st[sp-1] = bf64(math.Sqrt(f64of(st[sp-1])))
		case 0xA0:
			sp--
			st[sp-1] = bf64(f64of(st[sp-1]) + f64of(st[sp]))
		case 0xA1:
			sp--
			st[sp-1] = bf64(f64of(st[sp-1]) - f64of(st[sp]))
		case 0xA2:
			sp--
			st[sp-1] = bf64(f64of(st[sp-1]) * f64of(st[sp]))
		case 0xA3:
			sp--
			st[sp-1] = bf64(f64of(st[sp-1]) / f64of(st[sp]))
		case 0xA4:
			sp--
			st[sp-1] = bf64(fmin(f64of(st[sp-1]), f64of(st[sp])))
		case 0xA5:
			sp--
			st[sp-1] = bf64(fmax(f64of(st[sp-1]), f64of(st[sp])))
		case 0xA6:
			sp--
			st[sp-1] = st[sp-1]&^(1<<63) | st[sp]&(1<<63)

		// conversions
		case 0xA7:
			st[sp-1] = uint64(uint32(st[sp-1]))
		case 0xA8:
			st[sp-1] = truncS32(float64(f32of(st[sp-1])))
		case 0xA9:
			st[sp-1] = truncU32(float64(f32of(st[sp-1])))
		case 0xAA:
			st[sp-1] = truncS32(f64of(st[sp-1]))
		case 0xAB:
			st[sp-1] = truncU32(f64of(st[sp-1]))
		case 0xAC:
			st[sp-1] = uint64(int64(int32(st[sp-1])))
		case 0xAD:
			st[sp-1] = uint64(uint32(st[sp-1]))
		case 0xAE:
			st[sp-1] = truncS64(float64(f32of(st[sp-1])))
		case 0xAF:
			st[sp-1] = truncU64(float64(f32of(st[sp-1])))
		case 0xB0:
			st[sp-1] = truncS64(f64of(st[sp-1]))
		case 0xB1:
			st[sp-1] = truncU64(f64of(st[sp-1]))
		case 0xB2:
			st[sp-1] = bf32(float32(int32(st[sp-1])))
		case 0xB3:
			st[sp-1] = bf32(float32(uint32(st[sp-1])))
		case 0xB4:
			st[sp-1] = bf32(float32(int64(st[sp-1])))
		case 0xB5:
			st[sp-1] = bf32(float32(st[sp-1]))
		case 0xB6:
			st[sp-1] = bf32(float32(f64of(st[sp-1])))
		case 0xB7:
			st[sp-1] = bf64(float64(int32(st[sp-1])))
		case 0xB8:
			st[sp-1] = bf64(float64(uint32(st[sp-1])))
		case 0xB9:
			st[sp-1] = bf64(float64(int64(st[sp-1])))
		case 0xBA:
			st[sp-1] = bf64(float64(st[sp-1]))
		case 0xBB:
			st[sp-1] = bf64(float64(f32of(st[sp-1])))
		case 0xBC, 0xBD, 0xBE, 0xBF: // reinterpretations keep the bits
		case 0xC0:
			st[sp-1] = uint64(uint32(int32(int8(st[sp-1]))))
		case 0xC1:
			st[sp-1] = uint64(uint32(int32(int16(st[sp-1]))))
		case 0xC2:
			st[sp-1] = uint64(int64(int8(st[sp-1])))
		case 0xC3:
			st[sp-1] = uint64(int64(int16(st[sp-1])))
		case 0xC4:
			st[sp-1] = uint64(int64(int32(st[sp-1])))

		// references
		case 0xD0:
			st[sp] = 0
			sp++
		case 0xD1:
			st[sp-1] = b2u(st[sp-1] == 0)
		case 0xD2:
			st[sp] = uint64(ins.arg) + 1
			sp++

		// saturating truncation
		case 0x100:
			st[sp-1] = satS32(float64(f32of(st[sp-1])))
		case 0x101:
			st[sp-1] = satU32(float64(f32of(st[sp-1])))
		case 0x102:
			st[sp-1] = satS32(f64of(st[sp-1]))
		case 0x103:
			st[sp-1] = satU32(f64of(st[sp-1]))
		case 0x104:
			st[sp-1] = satS64(float64(f32of(st[sp-1])))
		case 0x105:
			st[sp-1] = satU64(float64(f32of(st[sp-1])))
		case 0x106:
			st[sp-1] = satS64(f64of(st[sp-1]))
		case 0x107:
			st[sp-1] = satU64(f64of(st[sp-1]))

		// bulk memory and tables
		case 0x108: // memory.init
			sp -= 3
			d, s, n := uint64(uint32(st[sp])), uint64(uint32(st[sp+1])), uint64(uint32(st[sp+2]))
			var src []byte
			if !in.dataGone[ins.arg] {
				src = in.m.datas[ins.arg].bytes
			}
			if s+n > uint64(len(src)) || d+n > uint64(len(in.mem)) {
				trap("memory access out of bounds")
			}
			copy(in.mem[d:d+n], src[s:s+n])
		case 0x109: // data.drop
			in.dataGone[ins.arg] = true
		case 0x10A: // memory.copy
			sp -= 3
			d, s, n := uint64(uint32(st[sp])), uint64(uint32(st[sp+1])), uint64(uint32(st[sp+2]))
			if s+n > uint64(len(in.mem)) || d+n > uint64(len(in.mem)) {
				trap("memory access out of bounds")
			}
			copy(in.mem[d:d+n], in.mem[s:s+n])
		case 0x10B: // memory.fill
			sp -= 3
			d, v, n := uint64(uint32(st[sp])), byte(st[sp+1]), uint64(uint32(st[sp+2]))
			if d+n > uint64(len(in.mem)) {
				trap("memory access out of bounds")
			}
			m := in.mem[d : d+n]
			for i := range m {
				m[i] = v
			}
		case 0x10C: // table.init
			sp -= 3
			d, s, n := uint64(uint32(st[sp])), uint64(uint32(st[sp+1])), uint64(uint32(st[sp+2]))
			tab := in.tables[ins.imm]
			var src []int32
			if !in.elemGone[ins.arg] {
				src = in.m.elems[ins.arg].funcs
			}
			if s+n > uint64(len(src)) || d+n > uint64(len(tab)) {
				trap("table access out of bounds")
			}
			copy(tab[d:d+n], src[s:s+n])
		case 0x10D: // elem.drop
			in.elemGone[ins.arg] = true
		case 0x10E: // table.copy
			sp -= 3
			d, s, n := uint64(uint32(st[sp])), uint64(uint32(st[sp+1])), uint64(uint32(st[sp+2]))
			dt, stb := in.tables[ins.arg], in.tables[ins.imm]
			if s+n > uint64(len(stb)) || d+n > uint64(len(dt)) {
				trap("table access out of bounds")
			}
			copy(dt[d:d+n], stb[s:s+n])
		case 0x10F: // table.grow
			sp--
			n := uint32(st[sp])
			tab := in.tables[ins.arg]
			init := int32(int64(st[sp-1]) - 1)
			old := len(tab)
			if uint64(old)+uint64(n) > 1<<20 {
				st[sp-1] = math.MaxUint32
				break
			}
			for i := uint32(0); i < n; i++ {
				tab = append(tab, init)
			}
			in.tables[ins.arg] = tab
			st[sp-1] = uint64(old)
		case 0x110: // table.size
			st[sp] = uint64(len(in.tables[ins.arg]))
			sp++
		case 0x111: // table.fill
			sp -= 3
			d, v, n := uint64(uint32(st[sp])), int32(int64(st[sp+1])-1), uint64(uint32(st[sp+2]))
			tab := in.tables[ins.arg]
			if d+n > uint64(len(tab)) {
				trap("table access out of bounds")
			}
			for i := d; i < d+n; i++ {
				tab[i] = v
			}
		default:
			trap("unsupported instruction 0x%x", ins.op)
		}
	}
}

package fabric

import (
	"sort"
	"sync"
	"unicode"
)

// Sets of runes, the alphabet of the string theory.
//
// Strings are sequences of Unicode scalar values. Two extra symbols stand
// outside Unicode: markBOT and markEOT, written around a word while a regular
// expression is compiled so that ^ and $ become ordinary symbols to match.

type rrange struct{ lo, hi rune }

// rset is a sorted list of disjoint, non-adjacent ranges.
type rset []rrange

const (
	runeMax rune = 0x10FFFF
	markBOT rune = 0x110000
	markEOT rune = 0x110001
)

var (
	realRunes = rset{{0, 0xD7FF}, {0xE000, runeMax}}
	extRunes  = rset{{0, 0xD7FF}, {0xE000, runeMax}, {markBOT, markEOT}}
)

func rsetOf(rs ...rrange) rset {
	out := make(rset, 0, len(rs))
	for _, r := range rs {
		if r.lo <= r.hi {
			out = append(out, r)
		}
	}
	return out.normalize()
}

func single(r rune) rset { return rset{{r, r}} }

func (a rset) normalize() rset {
	if len(a) < 2 {
		return a
	}
	sort.Slice(a, func(i, j int) bool { return a[i].lo < a[j].lo })
	out := a[:1]
	for _, r := range a[1:] {
		last := &out[len(out)-1]
		if r.lo <= last.hi+1 {
			if r.hi > last.hi {
				last.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func (a rset) isEmpty() bool { return len(a) == 0 }

func (a rset) has(r rune) bool {
	i := sort.Search(len(a), func(i int) bool { return a[i].hi >= r })
	return i < len(a) && a[i].lo <= r
}

func (a rset) union(b rset) rset {
	out := make(rset, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	return out.normalize()
}

func (a rset) inter(b rset) rset {
	var out rset
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		lo, hi := max(a[i].lo, b[j].lo), min(a[i].hi, b[j].hi)
		if lo <= hi {
			out = append(out, rrange{lo, hi})
		}
		if a[i].hi < b[j].hi {
			i++
		} else {
			j++
		}
	}
	return out
}

// complement returns the runes of universe that are not in a.
func (a rset) complement(universe rset) rset {
	var out rset
	for _, u := range universe {
		lo := u.lo
		for _, r := range a {
			if r.hi < lo || r.lo > u.hi {
				continue
			}
			if r.lo > lo {
				out = append(out, rrange{lo, r.lo - 1})
			}
			lo = r.hi + 1
			if lo > u.hi {
				break
			}
		}
		if lo <= u.hi {
			out = append(out, rrange{lo, u.hi})
		}
	}
	return out
}

func (a rset) minus(b rset) rset { return a.inter(b.complement(extRunes)) }

func (a rset) equal(b rset) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// preferred rune ranges for witnesses, most readable first
var preferred = []rrange{{'a', 'z'}, {'A', 'Z'}, {'0', '9'}, {'!', '~'}, {' ', ' '}, {0xA1, 0x24F}, {0x4E00, 0x4E10}}

// pick chooses a readable member of a non-empty set.
func (a rset) pick() rune {
	for _, p := range preferred {
		for _, r := range a {
			lo, hi := max(r.lo, p.lo), min(r.hi, p.hi)
			if lo <= hi {
				return lo
			}
		}
	}
	for _, r := range a {
		if r.lo <= runeMax {
			return r.lo
		}
	}
	return a[0].lo
}

// pick2 returns a second, different member when the set has one.
func (a rset) pick2(first rune) (rune, bool) {
	for _, p := range preferred {
		for _, r := range a {
			lo, hi := max(r.lo, p.lo), min(r.hi, p.hi)
			for c := lo; c <= hi && c < lo+3; c++ {
				if c != first {
					return c, true
				}
			}
		}
	}
	for _, r := range a {
		for c := r.lo; c <= r.hi && c < r.lo+3; c++ {
			if c != first && c <= runeMax {
				return c, true
			}
		}
	}
	return 0, false
}

// size counts the runes in the set (saturating).
func (a rset) size() int {
	n := 0
	for _, r := range a {
		n += int(r.hi-r.lo) + 1
		if n > 1<<30 {
			return 1 << 30
		}
	}
	return n
}

// ---- case mappings and white space ------------------------------------------

type caseMap struct {
	once sync.Once
	fn   func(rune) rune
	// exceptions are the runes the function changes, sorted, and their images
	from []rune
	to   []rune
}

func (m *caseMap) init() {
	m.once.Do(func() {
		for r := rune(0); r <= runeMax; r++ {
			if r >= 0xD800 && r <= 0xDFFF {
				continue
			}
			if t := m.fn(r); t != r {
				m.from = append(m.from, r)
				m.to = append(m.to, t)
			}
		}
	})
}

// preimage returns {r : fn(r) in s}.
func (m *caseMap) preimage(s rset) rset {
	m.init()
	var exc rset
	for _, r := range m.from {
		exc = append(exc, rrange{r, r})
	}
	exc = exc.normalize()
	out := s.minus(exc)
	var back rset
	for i, r := range m.from {
		if s.has(m.to[i]) {
			back = append(back, rrange{r, r})
		}
	}
	return out.union(back.normalize())
}

var (
	lowerMap = &caseMap{fn: unicode.ToLower}
	upperMap = &caseMap{fn: unicode.ToUpper}
)

var (
	spaceOnce sync.Once
	spaceSet  rset
)

// spaceRunes is the set strings.TrimSpace removes.
func spaceRunes() rset {
	spaceOnce.Do(func() {
		for r := rune(0); r < 0x30000; r++ {
			if unicode.IsSpace(r) {
				spaceSet = append(spaceSet, rrange{r, r})
			}
		}
		spaceSet = spaceSet.normalize()
	})
	return spaceSet
}

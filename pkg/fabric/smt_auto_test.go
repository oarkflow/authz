package fabric

import (
	"regexp"
	"testing"
)

// The automata are checked against the standard library over every word of a
// small alphabet: whatever the regexp package says a word does, the DFA must
// say the same.

func allWords(alpha []rune, maxLen int) []string {
	words := []string{""}
	frontier := []string{""}
	for l := 1; l <= maxLen; l++ {
		var next []string
		for _, w := range frontier {
			for _, r := range alpha {
				next = append(next, w+string(r))
			}
		}
		words = append(words, next...)
		frontier = next
	}
	return words
}

func TestRegexAutomatonAgreesWithGo(t *testing.T) {
	patterns := []string{
		`a`, `^a`, `a$`, `^a$`, `^ab*$`, `(a|b)c`, `^(ab|ba)+$`, `a.c`, `^[^a]+$`, `[a-c]{2}`, `^a{2,3}$`,
		`(?i)AB`, `(?i)^a$`, `^$`, ``, `b*`, `a|^b`, `a^`, `$a`, `(?s)a.b`, `a.b`, `[a-b]+c?`, `^(a|b)*c$`, `\d`, `^\w+$`, `x*y*`,
		`^(?:a|bc)*$`, `^[ab]{0,2}$`, `[[:upper:]]`,
	}
	alpha := []rune{'a', 'b', 'c', 'A', 'B', '1', '\n', ' ', '_'}
	words := allWords(alpha, 4)
	for _, p := range patterns {
		d, err := dfaRegex(p)
		if err != nil {
			t.Errorf("%q: %v", p, err)
			continue
		}
		re := regexp.MustCompile(p)
		for _, w := range words {
			if got, want := d.accepts(w), re.MatchString(w); got != want {
				t.Fatalf("pattern %q word %q: automaton %v, regexp %v", p, w, got, want)
			}
		}
		// the complement is exactly the words that do not match
		c := d.complement()
		for _, w := range words[:200] {
			if c.accepts(w) == re.MatchString(w) {
				t.Fatalf("complement of %q wrong on %q", p, w)
			}
		}
		// a witness, when there is one, really matches
		if !d.isEmpty() {
			for _, w := range d.words(5, 8) {
				if !re.MatchString(w) {
					t.Errorf("%q: witness %q does not match", p, w)
				}
			}
		} else if re.MatchString("") || re.MatchString("a") {
			t.Errorf("%q: automaton is empty but the regexp matches something", p)
		}
	}
	for _, p := range []string{`\bfoo`, `(?m)^a`, `a\B`} {
		if _, err := dfaRegex(p); err == nil {
			t.Errorf("%q should be reported as unsupported", p)
		}
	}
}

func TestOtherLanguages(t *testing.T) {
	alpha := []rune{'a', 'b', 'c', 'A', ' '}
	words := allWords(alpha, 4)
	cases := []struct {
		name string
		mk   func() (*dfa, error)
		ref  func(string) bool
	}{
		{"prefix", func() (*dfa, error) { return dfaAffix("ab", true, false) }, func(w string) bool { return len(w) >= 2 && w[:2] == "ab" }},
		{"suffix", func() (*dfa, error) { return dfaAffix("ab", false, true) }, func(w string) bool { return len(w) >= 2 && w[len(w)-2:] == "ab" }},
		{"contains", func() (*dfa, error) { return dfaAffix("ab", false, false) }, func(w string) bool { return regexp.MustCompile("ab").MatchString(w) }},
		{"literal", func() (*dfa, error) { return dfaLiteral("ab") }, func(w string) bool { return w == "ab" }},
		{"glob", func() (*dfa, error) { return dfaGlob("a*b") }, func(w string) bool { return glob("a*b", w) }},
		{"glob2", func() (*dfa, error) { return dfaGlob("*a*c") }, func(w string) bool { return glob("*a*c", w) }},
		{"glob3", func() (*dfa, error) { return dfaGlob("ab") }, func(w string) bool { return glob("ab", w) }},
		{"lt", func() (*dfa, error) { return dfaLex("ab", true, false) }, func(w string) bool { return w < "ab" }},
		{"le", func() (*dfa, error) { return dfaLex("ab", true, true) }, func(w string) bool { return w <= "ab" }},
		{"gt", func() (*dfa, error) { return dfaLex("ab", false, false) }, func(w string) bool { return w > "ab" }},
		{"ge", func() (*dfa, error) { return dfaLex("ab", false, true) }, func(w string) bool { return w >= "ab" }},
		{"lt empty", func() (*dfa, error) { return dfaLex("", true, false) }, func(w string) bool { return w < "" }},
		{"gt empty", func() (*dfa, error) { return dfaLex("", false, false) }, func(w string) bool { return w > "" }},
		{"len 2..3", func() (*dfa, error) { return dfaLen(2, 3) }, func(w string) bool { return len(w) >= 2 && len(w) <= 3 }},
		{"len >=2", func() (*dfa, error) { return dfaLen(2, -1) }, func(w string) bool { return len(w) >= 2 }},
		{"len 0", func() (*dfa, error) { return dfaLen(0, 0) }, func(w string) bool { return w == "" }},
		{"words", func() (*dfa, error) { return dfaWords([]string{"a", "bc", ""}) }, func(w string) bool { return w == "a" || w == "bc" || w == "" }},
	}
	for _, c := range cases {
		d, err := c.mk()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, w := range words {
			if got := d.accepts(w); got != c.ref(w) {
				t.Fatalf("%s on %q: automaton %v, reference %v", c.name, w, got, c.ref(w))
			}
		}
	}
	// intersection and the case preimages
	a, _ := dfaAffix("a", true, false)
	b, _ := dfaAffix("c", false, true)
	ab, _ := intersect(a, b)
	for _, w := range words {
		if want := len(w) > 0 && w[0] == 'a' && w[len(w)-1] == 'c'; ab.accepts(w) != want {
			t.Fatalf("intersection on %q", w)
		}
	}
	lit, _ := dfaLiteral("abc")
	low := preimageDFA(lit, lowerMap)
	up := preimageDFA(lit, upperMap)
	for _, w := range []string{"abc", "ABC", "aBc", "abd", "Abcd", "ABc"} {
		if got, want := low.accepts(w), lowerOf(w) == "abc"; got != want {
			t.Errorf("lower preimage on %q", w)
		}
		_ = up
	}
	if up.accepts("abc") {
		t.Error("upper(abc) is ABC, not abc")
	}
	upLit, _ := dfaLiteral("ABC")
	if !preimageDFA(upLit, upperMap).accepts("aBc") {
		t.Error("upper(aBc) is ABC")
	}
	tl, _ := dfaLiteral("ab")
	tr, err := trimPreimage(tl)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"ab", " ab", "ab  ", " \tab\n", "a b", "", " ", "abc", "a"} {
		if got, want := tr.accepts(w), trimOf(w) == "ab"; got != want {
			t.Errorf("trim preimage on %q: %v want %v", w, got, want)
		}
	}
	empty, _ := dfaLiteral("")
	te, _ := trimPreimage(empty)
	for _, w := range []string{"", " ", " \t ", "a", " a "} {
		if got, want := te.accepts(w), trimOf(w) == ""; got != want {
			t.Errorf("trim preimage of the empty word on %q", w)
		}
	}
	// lengths
	d, _ := dfaRegex(`^a{2,4}$`)
	ok, unbounded := d.lengths(8)
	if unbounded || ok[1] || !ok[2] || !ok[4] || ok[5] {
		t.Errorf("lengths of a{2,4}: %v unbounded=%v", ok, unbounded)
	}
	star, _ := dfaRegex(`^a*$`)
	if _, unb := star.lengths(4); !unb {
		t.Error("a* has unbounded length")
	}
}

func lowerOf(s string) string { return mapRunes(s, lowerMap.fn) }
func trimOf(s string) string  { return trimSpaceStd(s) }

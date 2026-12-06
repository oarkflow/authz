package fabric

import "strings"

func mapRunes(s string, f func(rune) rune) string { return strings.Map(f, s) }
func trimSpaceStd(s string) string                { return strings.TrimSpace(s) }

package node

import (
	"strings"
	"unicode"
)

type Node struct {
	Index     int
	Name      string
	Protocol  string
	Params    map[string]string
	Rejection string
	Blocked   bool
}

// Display keeps untrusted server labels on one bounded terminal line.
func Display(s string) string {
	var out strings.Builder
	n := 0
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		// Windows consoles may render regional-indicator emoji as separate glyphs.
		if r >= 0x1F1E6 && r <= 0x1F1FF && i+1 < len(runes) && runes[i+1] >= 0x1F1E6 && runes[i+1] <= 0x1F1FF {
			if n+4 > 64 {
				out.WriteRune('…')
				break
			}
			out.WriteRune('[')
			out.WriteRune('A' + r - 0x1F1E6)
			i++
			out.WriteRune('A' + runes[i] - 0x1F1E6)
			out.WriteRune(']')
			n += 4
			continue
		}
		if !unicode.IsPrint(r) {
			continue
		}
		if n == 64 {
			out.WriteRune('…')
			break
		}
		out.WriteRune(r)
		n++
	}
	return strings.TrimSpace(out.String())
}

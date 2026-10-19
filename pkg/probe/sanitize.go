package probe

import (
	"strings"
	"unicode"
)

func printable(value string, maxBytes int) string {
	var result strings.Builder
	for _, r := range value {
		if !unicode.IsPrint(r) {
			continue
		}
		if result.Len()+len(string(r)) > maxBytes {
			break
		}
		result.WriteRune(r)
	}
	return result.String()
}

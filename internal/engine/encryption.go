package engine

import (
	"encoding/base64"
	"errors"
	"strings"
)

// Pass only Xray's known encryption family and bounded public-key segments.
// Custom padding directives are intentionally unsupported. Never log the input.
func validateEncryption(raw string) (string, error) {
	if raw == "" || raw == "none" {
		return "none", nil
	}
	bad := errors.New("unsupported VLESS encryption fields")
	if len(raw) > 8192 {
		return "", bad
	}
	p := strings.Split(raw, ".")
	if len(p) < 4 || len(p) > 7 || p[0] != "mlkem768x25519plus" {
		return "", bad
	}
	switch p[1] {
	case "native", "xorpub", "random":
	default:
		return "", bad
	}
	switch p[2] {
	case "1rtt", "0rtt":
	default:
		return "", bad
	}
	for _, part := range p[3:] {
		key, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || (len(key) != 32 && len(key) != 1184) {
			return "", bad
		}
	}
	return raw, nil
}

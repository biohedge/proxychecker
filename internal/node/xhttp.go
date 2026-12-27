package node

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/KOBRIjK/proxychecker/internal/safe"
)

// Only explicitly reviewed fields are copied into the engine. Untrusted extra
// objects cannot set downloadSettings, proxy chains, sockets or arbitrary headers.
type XHTTPSettings struct {
	Host          string `json:"host,omitempty"`
	Path          string `json:"path,omitempty"`
	Mode          string `json:"mode,omitempty"`
	NoGRPCHeader  bool   `json:"noGRPCHeader,omitempty"`
	NoSSEHeader   bool   `json:"noSSEHeader,omitempty"`
	XPaddingBytes string `json:"xPaddingBytes,omitempty"`
}

func ParseXHTTP(p map[string]string) (*XHTTPSettings, error) {
	cfg := &XHTTPSettings{Host: p["host"], Path: p["path"], Mode: p["mode"]}
	for _, key := range []string{"downloadSettings", "headers", "sockopt"} {
		if p[key] != "" {
			return nil, errors.New("unsupported XHTTP custom routing or headers")
		}
	}
	if extra := p["extra"]; extra != "" {
		var fields map[string]json.RawMessage
		if len(extra) > 4096 || json.Unmarshal([]byte(extra), &fields) != nil || fields == nil {
			return nil, errors.New("invalid XHTTP extra")
		}
		for key, value := range fields {
			switch key {
			case "noGRPCHeader":
				if json.Unmarshal(value, &cfg.NoGRPCHeader) != nil {
					return nil, errors.New("invalid XHTTP header option")
				}
			case "noSSEHeader":
				if json.Unmarshal(value, &cfg.NoSSEHeader) != nil {
					return nil, errors.New("invalid XHTTP header option")
				}
			case "xPaddingBytes":
				if json.Unmarshal(value, &cfg.XPaddingBytes) != nil {
					return nil, errors.New("unsupported XHTTP padding")
				}
			default:
				return nil, errors.New("unsupported XHTTP extra option")
			}
		}
	}
	if cfg.Host != "" {
		if _, err := safe.Host(cfg.Host); err != nil {
			return nil, errors.New("invalid XHTTP host")
		}
	}
	if cfg.Path != "" {
		u, err := url.Parse(cfg.Path)
		if err != nil || !strings.HasPrefix(cfg.Path, "/") || strings.HasPrefix(cfg.Path, "//") ||
			u.IsAbs() || u.Host != "" || u.Fragment != "" || strings.ContainsAny(cfg.Path, "\\\r\n\x00") || len(cfg.Path) > 2048 {
			return nil, errors.New("invalid XHTTP path")
		}
	}
	switch cfg.Mode {
	case "", "auto", "packet-up", "stream-up", "stream-one":
	default:
		return nil, errors.New("unsupported XHTTP mode")
	}
	if cfg.XPaddingBytes != "" {
		// Support bounded padding ranges only.
		if !validPadding(cfg.XPaddingBytes) {
			return nil, errors.New("invalid XHTTP padding range")
		}
	}
	return cfg, nil
}

// Xray's integer range syntax uses a decimal value or two values separated by a dash.
func validPadding(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) > 2 {
		return false
	}
	last := 0
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 4096 || n < last {
			return false
		}
		last = n
	}
	return true
}

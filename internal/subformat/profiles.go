package subformat

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/KOBRIjK/proxychecker/internal/node"
)

// Never load a provider's Xray configuration into the engine. Only copy
// connection fields. Listeners, files, DNS, routing and scripts are ignored.
type profile struct {
	Remarks   string
	Outbounds []json.RawMessage
}

type account struct {
	ID         string
	Flow       string
	Encryption string
}

type endpoint struct {
	Address string
	Port    int
	Users   []account
}

type settings struct {
	account
	Address string
	Port    int
	Vnext   []endpoint
}

type profileOut struct {
	Protocol       string
	Settings       settings
	ProxySettings  json.RawMessage
	StreamSettings struct {
		Network     string
		Security    string
		Sockopt     struct{ DialerProxy string }
		TLSSettings struct {
			ServerName           string
			Fingerprint          string
			AllowInsecure        bool
			PinnedPeerCertSha256 json.RawMessage
			Certificates         json.RawMessage
		}
		RealitySettings struct {
			ServerName  string
			PublicKey   string
			Password    string
			ShortID     string
			SpiderX     string
			Fingerprint string
		}
		WSSettings struct {
			Host    string
			Path    string
			Headers struct{ Host string }
		}
		GRPCSettings      struct{ ServiceName string }
		XHTTPSettings     json.RawMessage
		SplitHTTPSettings json.RawMessage
	}
}

func (o *profileOut) extract(label string) (node.Node, bool) {
	s, t := o.Settings, o.StreamSettings
	if o.Protocol != "vless" {
		return node.Node{}, false
	}
	reject := func(reason string, blocked bool) (node.Node, bool) {
		return node.Node{Name: node.Display(label), Protocol: "vless", Rejection: reason, Blocked: blocked}, true
	}
	if len(o.ProxySettings) != 0 || t.Sockopt.DialerProxy != "" {
		return reject("custom proxy chain", true)
	}
	if len(s.Vnext) != 0 {
		if len(s.Vnext) != 1 || len(s.Vnext[0].Users) != 1 || s.Address != "" || s.ID != "" {
			return reject("unsupported VLESS endpoint list", false)
		}
		v := s.Vnext[0]
		s.Address, s.Port, s.account = v.Address, v.Port, v.Users[0]
	}
	if s.ID == "" || s.Address == "" || s.Port < 1 || s.Port > 65535 {
		return reject("invalid VLESS endpoint", false)
	}
	p := map[string]string{
		"address": s.Address, "port": strconv.Itoa(s.Port), "uuid": s.ID,
		"flow": s.Flow, "encryption": s.Encryption, "type": t.Network, "security": t.Security,
	}
	switch t.Security {
	case "tls":
		cfg := t.TLSSettings
		if cfg.AllowInsecure || len(cfg.PinnedPeerCertSha256) > 0 || len(cfg.Certificates) > 0 {
			return reject("custom or insecure TLS certificate settings", true)
		}
		p["sni"], p["fp"] = cfg.ServerName, cfg.Fingerprint
	case "reality":
		cfg := t.RealitySettings
		p["sni"], p["fp"], p["pbk"] = cfg.ServerName, cfg.Fingerprint, cfg.PublicKey
		if p["pbk"] == "" {
			p["pbk"] = cfg.Password
		}
		p["sid"], p["spx"] = cfg.ShortID, cfg.SpiderX
	default:
		return reject("TLS or REALITY required", true)
	}
	switch t.Network {
	case "ws":
		p["host"], p["path"] = t.WSSettings.Host, t.WSSettings.Path
		if p["host"] == "" {
			p["host"] = t.WSSettings.Headers.Host
		}
	case "xhttp", "splithttp":
		raw := t.XHTTPSettings
		if len(raw) == 0 {
			raw = t.SplitHTTPSettings
		}
		if len(raw) > 0 {
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil || fields == nil {
				return reject("invalid XHTTP settings", false)
			}
			extra := map[string]json.RawMessage{}
			for key, value := range fields {
				switch key {
				case "host", "path", "mode":
					var v string
					if json.Unmarshal(value, &v) != nil {
						return reject("invalid XHTTP fields", false)
					}
					p[key] = v
				case "noGRPCHeader", "noSSEHeader", "xPaddingBytes":
					extra[key] = value
				case "extra":
					var nested map[string]json.RawMessage
					if json.Unmarshal(value, &nested) != nil || nested == nil {
						return reject("invalid XHTTP extra", false)
					}
					for k, v := range nested {
						if k != "noGRPCHeader" && k != "noSSEHeader" && k != "xPaddingBytes" {
							return reject("unsupported XHTTP extra option", false)
						}
						extra[k] = v
					}
				default:
					return reject("unsupported XHTTP custom settings", false)
				}
			}
			if len(extra) > 0 {
				data, _ := json.Marshal(extra)
				p["extra"] = string(data)
			}
		}
	case "grpc":
		p["serviceName"] = t.GRPCSettings.ServiceName
	case "", "raw", "tcp":
	default:
		return reject("unsupported transport", false)
	}
	total := 0
	for _, val := range p {
		total += len(val)
		if total > MaxLink || strings.ContainsAny(val, "\x00\r\n") {
			return reject("oversized or invalid configuration", true)
		}
	}
	if label = node.Display(label); label == "" {
		label = node.Display(s.Address)
	}
	return node.Node{Name: label, Protocol: "vless", Params: p}, true
}

func parseProfiles(data []byte) ([]node.Node, error) {
	if len(data) == 0 || !json.Valid(data) {
		return nil, jsonFormat
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	array := data[0] == '['
	if array {
		if _, err := dec.Token(); err != nil {
			return nil, jsonFormat
		}
	}
	var out []node.Node
	for i := 0; !array || dec.More(); i++ {
		if i >= MaxNodes {
			return nil, limit
		}
		var prof profile
		if err := dec.Decode(&prof); err != nil {
			return nil, jsonFormat
		}
		if len(prof.Outbounds) > MaxNodes {
			return nil, limit
		}
		for _, raw := range prof.Outbounds {
			var o profileOut
			if err := json.Unmarshal(raw, &o); err != nil {
				continue
			}
			n, ok := o.extract(prof.Remarks)
			if !ok {
				continue
			}
			if len(out) >= MaxNodes {
				return nil, limit
			}
			out = append(out, n)
		}
		if !array {
			break
		}
	}
	if len(out) == 0 {
		return nil, jsonFormat
	}
	return out, nil
}

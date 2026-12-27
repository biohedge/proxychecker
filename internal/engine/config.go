package engine

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/KOBRIjK/proxychecker/internal/safe"

	"github.com/KOBRIjK/proxychecker/internal/node"
)

type instanceConfig struct {
	Log       logConfig   `json:"log"`
	Outbounds []outbound  `json:"outbounds"`
	Routing   interface{} `json:"routing,omitempty"`
}

type logConfig struct {
	LogLevel string `json:"loglevel"`
}

type outbound struct {
	Tag            string          `json:"tag,omitempty"`
	Protocol       string          `json:"protocol"`
	Settings       vlessSettings   `json:"settings"`
	StreamSettings *streamSettings `json:"streamSettings,omitempty"`
	Mux            *muxConfig      `json:"mux,omitempty"`
}

type muxConfig struct {
	Enabled     bool `json:"enabled"`
	Concurrency int  `json:"concurrency"`
}

type vlessSettings struct {
	Address    string `json:"address"`
	Port       int    `json:"port"`
	ID         string `json:"id"`
	Encryption string `json:"encryption"`
	Flow       string `json:"flow,omitempty"`
}

type streamSettings struct {
	Network         string              `json:"network"`
	Security        string              `json:"security,omitempty"`
	TLSSettings     *tlsSettings        `json:"tlsSettings,omitempty"`
	RealitySettings *realitySettings    `json:"realitySettings,omitempty"`
	XHTTPSettings   *node.XHTTPSettings `json:"xhttpSettings,omitempty"`
	WSSettings      *wsSettings         `json:"wsSettings,omitempty"`
	GRPCCettings    *grpcSettings       `json:"grpcSettings,omitempty"`
	TCPSettings     *tcpSettings        `json:"tcpSettings,omitempty"`
}

type tlsSettings struct {
	ServerName  string `json:"serverName,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type realitySettings struct {
	ServerName  string `json:"serverName"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
	SpiderX     string `json:"spiderX,omitempty"`
}

type wsSettings struct {
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`
}

type grpcSettings struct {
	ServiceName string `json:"serviceName"`
}

type tcpSettings struct {
	Header *tcpHeader `json:"header,omitempty"`
}

type tcpHeader struct {
	Type string `json:"type"`
}

func BuildOutbound(n node.Node) (outbound, error) {
	p := n.Params
	address := p["address"]
	portStr := p["port"]
	id := p["uuid"]
	if address == "" || portStr == "" || id == "" {
		return outbound{}, errors.New("node is missing address, port or uuid")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return outbound{}, errors.New("bad port")
	}

	out := outbound{
		Protocol: "vless",
		Settings: vlessSettings{Address: address, Port: port, ID: id, Encryption: "none", Flow: p["flow"]},
	}
	for key, val := range p {
		switch strings.ToLower(key) {
		case "allowinsecure", "insecure", "skipcertverify", "skip-cert-verify":
			if val != "0" && !strings.EqualFold(val, "false") {
				return outbound{}, blockedConfig("insecure TLS options rejected")
			}
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			return outbound{}, blockedConfig("invalid characters in node")
		}
	}
	if strings.EqualFold(p["fp"], "unsafe") {
		return outbound{}, blockedConfig("unsafe TLS fingerprint")
	}
	if p["flow"] != "" && p["flow"] != "xtls-rprx-vision" && p["flow"] != "xtls-rprx-vision-udp443" {
		return outbound{}, errors.New("unsupported VLESS flow")
	}
	encryption, err := validateEncryption(p["encryption"])
	if err != nil {
		return outbound{}, err
	}
	out.Settings.Encryption = encryption
	if p["sni"] != "" {
		if _, err := safe.Host(p["sni"]); err != nil {
			return outbound{}, errors.New("invalid server name")
		}
	}

	stream := &streamSettings{Network: "tcp"}
	switch p["type"] {
	case "", "raw", "tcp":
		stream.Network = "tcp"
		if ht := p["headerType"]; ht != "" && ht != "none" {
			stream.TCPSettings = &tcpSettings{Header: &tcpHeader{Type: ht}}
		}
	case "xhttp", "splithttp":
		x, err := node.ParseXHTTP(p)
		if err != nil {
			return outbound{}, err
		}
		stream.Network = "xhttp"
		stream.XHTTPSettings = x
	case "ws":
		stream.Network = "ws"
		ws := &wsSettings{}
		if path := p["path"]; path != "" {
			ws.Path = path
		}
		if host := p["host"]; host != "" {
			ws.Host = host
		}
		stream.WSSettings = ws
	case "grpc":
		stream.Network = "grpc"
		stream.GRPCCettings = &grpcSettings{ServiceName: p["serviceName"]}
	default:
		return outbound{}, errors.New("unsupported transport")
	}

	switch p["security"] {
	case "", "none":
		return outbound{}, blockedConfig("unsupported security: TLS or REALITY required")
	case "tls":
		stream.Security = "tls"
		stream.TLSSettings = &tlsSettings{
			ServerName:  p["sni"],
			Fingerprint: p["fp"],
		}
	case "reality":
		if p["pbk"] == "" {
			return outbound{}, errors.New("reality requires pbk (public key)")
		}
		if p["sni"] == "" {
			return outbound{}, errors.New("REALITY requires SNI")
		}
		if key, err := base64.RawURLEncoding.DecodeString(p["pbk"]); err != nil || len(key) != 32 {
			return outbound{}, errors.New("invalid REALITY public key")
		}
		if sid, err := hex.DecodeString(p["sid"]); err != nil || len(sid) > 8 {
			return outbound{}, errors.New("invalid REALITY short ID")
		}
		if p["spx"] != "" && (!strings.HasPrefix(p["spx"], "/") || strings.ContainsAny(p["spx"], "?#%")) {
			return outbound{}, errors.New("unsupported REALITY spider path")
		}
		stream.Security = "reality"
		fp := p["fp"]
		if fp == "" {
			fp = "chrome"
		}
		stream.RealitySettings = &realitySettings{
			ServerName:  p["sni"],
			Fingerprint: fp,
			PublicKey:   p["pbk"],
			ShortID:     p["sid"],
			SpiderX:     p["spx"],
		}
	default:
		return outbound{}, errors.New("unsupported security")
	}
	out.StreamSettings = stream
	return out, nil
}

func buildInstanceJSON(out outbound) ([]byte, error) {
	return json.Marshal(instanceConfig{
		Log:       logConfig{LogLevel: "none"},
		Outbounds: []outbound{out},
	})
}

package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func params(kv ...string) node.Node {
	p := map[string]string{
		"uuid":    "8f1e2f61-e722-4b91-8003-5c6d663745b2",
		"address": "example.com",
		"port":    "443",
	}
	for i := 0; i < len(kv); i += 2 {
		p[kv[i]] = kv[i+1]
	}
	return node.Node{Name: "test", Protocol: "vless", Params: p}
}

func outboundJSON(t *testing.T, n node.Node) string {
	t.Helper()
	out, err := BuildOutbound(n)
	require.NoError(t, err)
	b, err := json.MarshalIndent(out, "", "  ")
	require.NoError(t, err)
	return string(b)
}

func TestBuildOutboundRealityVision(t *testing.T) {
	t.Parallel()

	got := outboundJSON(t, params(
		"type", "tcp",
		"security", "reality",
		"pbk", "pUb9Pm3ovM6DVzGPI19xH4XZmTQBLKTSzqJMo7rWAnE",
		"sni", "yahoo.com",
		"fp", "chrome",
		"sid", "6ba85179e30d4fc2",
		"spx", "/",
		"flow", "xtls-rprx-vision",
	))
	assert.JSONEq(t, `{
	  "protocol": "vless",
	  "settings": {
	      "address": "example.com",
	      "port": 443,
	      "id": "8f1e2f61-e722-4b91-8003-5c6d663745b2",
	      "encryption": "none",
	      "flow": "xtls-rprx-vision"
	  },
	  "streamSettings": {
	    "network": "tcp",
	    "security": "reality",
	    "realitySettings": {
	      "serverName": "yahoo.com",
	      "fingerprint": "chrome",
	      "publicKey": "pUb9Pm3ovM6DVzGPI19xH4XZmTQBLKTSzqJMo7rWAnE",
	      "shortId": "6ba85179e30d4fc2",
	      "spiderX": "/"
	    }
	  }
	}`, got)
}

func TestBuildOutboundWSTLS(t *testing.T) {
	t.Parallel()

	got := outboundJSON(t, params("type", "ws", "security", "tls", "path", "/ws", "host", "ws.example.com", "sni", "sni.example.com"))
	assert.JSONEq(t, `{
	  "protocol": "vless",
	  "settings": {
	      "address": "example.com",
	      "port": 443,
	      "id": "8f1e2f61-e722-4b91-8003-5c6d663745b2", "encryption": "none"
	  },
	  "streamSettings": {
	    "network": "ws",
	    "security": "tls",
	    "tlsSettings": {"serverName": "sni.example.com"},
	    "wsSettings": {"path": "/ws", "host": "ws.example.com"}
	  }
	}`, got)
}

func TestBuildOutboundGRPCTLS(t *testing.T) {
	t.Parallel()

	got := outboundJSON(t, params("type", "grpc", "serviceName", "GRPCService", "security", "tls", "sni", "g.example.com"))
	assert.JSONEq(t, `{
	  "protocol": "vless",
	  "settings": {
	      "address": "example.com",
	      "port": 443,
	      "id": "8f1e2f61-e722-4b91-8003-5c6d663745b2", "encryption": "none"
	  },
	  "streamSettings": {
	    "network": "grpc",
	    "security": "tls",
	    "tlsSettings": {"serverName": "g.example.com"},
	    "grpcSettings": {"serviceName": "GRPCService"}
	  }
	}`, got)
}

func TestBuildOutboundValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		n    node.Node
		want string
	}{
		{"missing uuid", node.Node{Protocol: "vless", Params: map[string]string{"address": "a", "port": "1"}}, "missing address, port or uuid"},
		{"bad port", params("port", "0"), "bad port"},
		{"bad port str", params("port", "abc"), "bad port"},
		{"reality no pbk", params("security", "reality"), "reality requires pbk"},
		{"bad security", params("security", "magic"), "unsupported security"},
		{"bad transport", params("type", "smoke"), "unsupported transport"},
	}
	for _, tc := range cases {
		_, err := BuildOutbound(tc.n)
		assert.ErrorContains(t, err, tc.want, tc.name)
	}
}

func TestFindUnsupported(t *testing.T) {
	t.Parallel()

	_, err := (&Pool{}).Find(node.Node{Protocol: "amnezia"})
	assert.ErrorIs(t, err, ErrUnsupportedProtocol)
	assert.True(t, strings.Contains(err.Error(), "amnezia"))

	e, err := (&Pool{}).Find(node.Node{Protocol: "vless"})
	assert.NoError(t, err)
	assert.Equal(t, "vless", e.Protocol())
}

func TestRejectDowngrade(t *testing.T) {
	for _, n := range []node.Node{
		params(), params("security", "none"), params("security", "tls", "allowInsecure", "1"),
		params("security", "tls", "ALLOWINSECURE", "true"), params("security", "tls", "fp", "unsafe"),
		params("security", "tls", "host", "host\r\n"),
	} {
		_, err := BuildOutbound(n)
		require.Error(t, err)
	}
}

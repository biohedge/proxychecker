package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func TestStartLifecycle(t *testing.T) {
	n := params("address", "1.1.1.1", "security", "tls", "sni", "example.com")
	p, nodes, err := Open([]node.Node{n, params("address", "127.0.0.1", "security", "tls")}, 2, time.Second)
	require.NoError(t, err)
	defer p.Close()
	tunnel, stop, err := p.Start(nodes[0])
	require.NoError(t, err)
	require.NotNil(t, tunnel.DialContext)
	stop()
	_, _, err = p.Start(nodes[1])
	require.Error(t, err)
	assert.Empty(t, nodes[1].Params)
}

func TestNoListener(t *testing.T) {
	out, err := BuildOutbound(params("security", "tls"))
	require.NoError(t, err)
	b, err := buildInstanceJSON(out)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "inbounds")
	assert.NotContains(t, string(b), "allowInsecure")
}

func TestTunnelRoundTrip(t *testing.T) {
	const uuid = "8f1e2f61-e722-4b91-8003-5c6d663745b2"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "pong-through-tunnel")
	}))
	t.Cleanup(upstream.Close)
	serverPort := startVlessServer(t, uuid, upstream.Listener.Addr().(*net.TCPAddr).Port)
	// Only the fixture can build plaintext loopback. Blackhole is the default
	// to catch any regression in the forced outbound selection.
	config := fmt.Sprintf(`{"log":{"loglevel":"none"},"outbounds":[
		{"protocol":"blackhole","tag":"blocked"},
		{"protocol":"vless","tag":"test","settings":{"address":"127.0.0.1","port":%d,"id":"%s","encryption":"none"}}]}`, serverPort, uuid)
	cfg, err := serial.LoadJSONConfig(bytes.NewBufferString(config))
	require.NoError(t, err)
	inst, err := xcore.New(cfg)
	require.NoError(t, err)
	defer inst.Close()
	require.NoError(t, inst.Start())
	p := &Pool{core: inst, tags: map[int]string{0: "test"}}
	tunnel, _, err := p.Start(node.Node{})
	require.NoError(t, err)
	httpClient := &http.Client{
		Transport: &http.Transport{DialContext: tunnel.DialContext},
		Timeout:   10 * time.Second,
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, upstream.URL+"/ping", nil)
	require.NoError(t, err)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "pong-through-tunnel", string(body))
}

func startVlessServer(t *testing.T, uuid string, targetPort int) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen":   "127.0.0.1",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []any{map[string]any{"id": uuid}},
				"decryption": "none",
			},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{
				// This fixture can reach only the local test HTTP endpoint.
				"firewall": []any{
					map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": targetPort},
					map[string]any{"action": "block"},
				},
			},
		}},
	}
	b, err := json.Marshal(cfg)
	require.NoError(t, err)

	coreCfg, err := serial.LoadJSONConfig(bytes.NewReader(b))
	require.NoError(t, err)
	inst, err := xcore.New(coreCfg)
	require.NoError(t, err)
	require.NoError(t, inst.Start())
	t.Cleanup(func() { _ = inst.Close() })

	return port
}

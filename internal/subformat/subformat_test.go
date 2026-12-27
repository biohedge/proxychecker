package subformat

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KOBRIjK/proxychecker/internal/safe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	realityLink = "vless://8f1e2f61-e722-4b91-8003-5c6d663745b2@example.com:443?type=tcp&security=reality&pbk=pUb9Pm3ovM6DVzGPI19xH4XZmTQBLKTSzqJMo7rWAnE&fp=chrome&sni=yahoo.com&sid=6ba85179e30d4fc2&spx=%2F&flow=xtls-rprx-vision#Reality%20Node"
	wsLink      = "vless://8f1e2f61-e722-4b91-8003-5c6d663745b2@cdn.example.com:443?type=ws&security=tls&path=%2Fws&host=ws.example.com#WS Node"
	grpcLink    = "vless://8f1e2f61-e722-4b91-8003-5c6d663745b2@g.example.com:8443?type=grpc&serviceName=GRPCService&security=tls#grpc-node"
)

func TestParseVlessLink(t *testing.T) {
	t.Parallel()

	t.Run("reality vision", func(t *testing.T) {
		t.Parallel()
		n, err := ParseVlessLink(realityLink)
		require.NoError(t, err)
		assert.Equal(t, "Reality Node", n.Name)
		assert.Equal(t, "vless", n.Protocol)
		assert.Equal(t, "8f1e2f61-e722-4b91-8003-5c6d663745b2", n.Params["uuid"])
		assert.Equal(t, "example.com", n.Params["address"])
		assert.Equal(t, "443", n.Params["port"])
		assert.Equal(t, "reality", n.Params["security"])
		assert.Equal(t, "xtls-rprx-vision", n.Params["flow"])
		assert.Equal(t, "chrome", n.Params["fp"])
		assert.Equal(t, "yahoo.com", n.Params["sni"])
		assert.Equal(t, "pUb9Pm3ovM6DVzGPI19xH4XZmTQBLKTSzqJMo7rWAnE", n.Params["pbk"])
		assert.Equal(t, "6ba85179e30d4fc2", n.Params["sid"])
	})

	t.Run("websocket tls", func(t *testing.T) {
		t.Parallel()
		n, err := ParseVlessLink(wsLink)
		require.NoError(t, err)
		assert.Equal(t, "WS Node", n.Name)
		assert.Equal(t, "/ws", n.Params["path"])
		assert.Equal(t, "ws.example.com", n.Params["host"])
		assert.Equal(t, "tls", n.Params["security"])
	})

	t.Run("grpc tls", func(t *testing.T) {
		t.Parallel()
		n, err := ParseVlessLink(grpcLink)
		require.NoError(t, err)
		assert.Equal(t, "GRPCService", n.Params["serviceName"])
		assert.Equal(t, "grpc", n.Params["type"])
	})

	t.Run("invalid links rejected", func(t *testing.T) {
		t.Parallel()
		for _, link := range []string{
			"",
			"https://example.com",
			"vless://@example.com:443#noid",
			"vless://uuid@example.com:notaport#badport",
			"vless://uuid@#noaddr",
		} {
			_, err := ParseVlessLink(link)
			assert.Error(t, err, "link %q should fail", link)
		}
	})
}

func base64Sub(links ...string) string {
	return base64Encode(strings.Join(links, "\n"))
}

func TestClassicFormatDetectAndParse(t *testing.T) {
	t.Parallel()

	f := ClassicVlessBase64{}
	body := []byte(base64Sub(realityLink, wsLink, grpcLink))

	assert.True(t, f.Detect(body))
	nodes, err := f.Parse(body)
	require.NoError(t, err)
	require.Len(t, nodes, 3)
	assert.Equal(t, "Reality Node", nodes[0].Name)
	assert.Equal(t, "WS Node", nodes[1].Name)
	assert.Equal(t, "grpc-node", nodes[2].Name)

	assert.False(t, f.Detect([]byte("hello world")))
}

func TestClassicFormatSkipsGarbageLines(t *testing.T) {
	t.Parallel()

	f := ClassicVlessBase64{}
	mixed := base64Sub("garbage line", realityLink, "", "not a link", wsLink)
	nodes, err := f.Parse([]byte(mixed))
	require.NoError(t, err)
	require.Len(t, nodes, 2)
}

func TestUnrecognizedBodyFailsWithSafeFormatHint(t *testing.T) {
	t.Parallel()

	_, err := parseBody([]byte(`{"some": "json"}`))
	require.Error(t, err)
	assert.ErrorIs(t, err, jsonFormat)
	_, err = parseBody([]byte("not a supported subscription"))
	assert.ErrorIs(t, err, other)
}

func TestEmptySubscriptionFails(t *testing.T) {
	t.Parallel()

	f := ClassicVlessBase64{}
	_, err := f.Parse([]byte(base64Encode("\n\n  \n")))
	require.Error(t, err)
}

func TestResolveFetchesURL(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(base64Sub(wsLink)))
	}))
	defer srv.Close()

	nodes, err := resolve([]string{srv.URL}, srv.Client())
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	assert.Equal(t, "WS Node", nodes[0].Name)
}

func TestResolveDirectLinks(t *testing.T) {
	t.Parallel()

	nodes, err := Resolve([]string{realityLink, grpcLink})
	require.NoError(t, err)
	require.Len(t, nodes, 2)
}

func base64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func TestNoSecretOnFailure(t *testing.T) {
	for _, raw := range []string{"http://example.org/PRIVATE", "vless://PRIVATE@bad", "https://127.0.0.1/PRIVATE"} {
		_, err := Resolve([]string{raw})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "PRIVATE")
	}
}

func TestBoundedInputAndLabels(t *testing.T) {
	n, err := ParseVlessLink(strings.Split(wsLink, "#")[0] + "#ok%1B%0D%0A%E2%80%AE")
	require.NoError(t, err)
	assert.Equal(t, "ok", n.Name)
	_, err = parseBody([]byte(strings.Repeat(wsLink+"\n", MaxNodes+1)))
	require.Error(t, err)
}

func TestRedirectIsNotFollowed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/start" {
			t.Error("redirect followed")
		}
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = safe.NoRedirect
	_, err := resolve([]string{srv.URL + "/start"}, client)
	require.Error(t, err)
}

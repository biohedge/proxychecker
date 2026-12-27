package engine

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestXHTTPBuildAndPolicy(t *testing.T) {
	for _, transport := range []string{"xhttp", "splithttp"} {
		n := params("type", transport, "security", "tls", "address", "1.1.1.1", "sni", "example.org", "host", "example.org", "path", "/test", "mode", "stream-up", "extra", `{"noGRPCHeader":true,"xPaddingBytes":"100-200"}`)
		ready, handler := prepare(n, 0, time.Second)
		require.NotNil(t, handler, ready.Rejection)
		require.Empty(t, ready.Rejection)
	}
	for _, extra := range []string{`{"downloadSettings":{"address":"127.0.0.1"}}`, `{"headers":{"Host":"private"}}`, `{"xPaddingBytes":"1-99999999"}`} {
		_, err := BuildOutbound(params("type", "xhttp", "security", "tls", "extra", extra))
		require.Error(t, err)
	}
	for _, n := range []struct{ address, security string }{{"127.0.0.1", "tls"}, {"1.1.1.1", "none"}} {
		ready, handler := prepare(params("address", n.address, "security", n.security), 0, time.Second)
		require.Nil(t, handler)
		require.True(t, ready.Blocked)
		require.NotEmpty(t, ready.Rejection)
	}
}

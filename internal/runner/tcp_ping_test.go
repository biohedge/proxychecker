package runner

import (
	"net"
	"testing"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTCPPingLocalListener(t *testing.T) {
	t.Parallel()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()

	d, err := tcpPing(l.Addr().String())
	require.NoError(t, err)
	assert.Greater(t, d, time.Duration(0))
}

func TestTCPPingClosedPort(t *testing.T) {
	t.Parallel()

	_, err := tcpPing("127.0.0.1:1")
	assert.Error(t, err)
}

func TestEndpoint(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "example.com:443", endpoint(node.Node{Params: map[string]string{"address": "example.com", "port": "443"}}))
	assert.Empty(t, endpoint(node.Node{}))
}

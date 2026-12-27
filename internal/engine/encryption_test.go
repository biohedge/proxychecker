package engine

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func TestVLESSAdvancedEncryption(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	enc := "mlkem768x25519plus.native.1rtt." + key
	out, err := BuildOutbound(params("security", "tls", "encryption", enc))
	require.NoError(t, err)
	require.Equal(t, enc, out.Settings.Encryption)
	data, err := buildInstanceJSON(out)
	require.NoError(t, err)
	_, err = serial.LoadJSONConfig(bytes.NewReader(data))
	require.NoError(t, err)
	for _, raw := range []string{"unknown", "mlkem768x25519plus.unknown.1rtt." + key, "mlkem768x25519plus.native.1rtt.100-400." + key} {
		_, err := BuildOutbound(params("security", "tls", "encryption", raw))
		require.ErrorContains(t, err, "unsupported VLESS encryption")
		require.NotContains(t, err.Error(), key)
	}
}

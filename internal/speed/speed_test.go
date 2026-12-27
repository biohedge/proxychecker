package speed

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sampleList = `[
  {"id":"100","host":"waw-1.test.net:8080","name":"Warsaw","country":"Poland","cc":"PL","sponsor":"AlphaNet"},
  {"id":"200","host":"vie-1.test.net:8080","name":"Vienna","country":"Austria","cc":"AT","sponsor":"BetaNet"},
  {"id":"300","host":"waw-2.test.net:8080","name":"Warsaw","country":"Poland","cc":"PL","sponsor":"GammaNet"}
]`

func withFakeList(t *testing.T, body string, status int) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	oldClient := listClient
	listClient = srv.Client()
	t.Cleanup(func() { listClient = oldClient })
	oldURL := serverListURL
	setListURL(srv.URL)
	t.Cleanup(func() { setListURL(oldURL) })
}

func withProbes(t *testing.T, rtts map[string]time.Duration) {
	t.Helper()
	old := probeServer
	probeServer = func(host string) time.Duration { return rtts[host] }
	t.Cleanup(func() { probeServer = old })
}

func TestFindUnknownProviderListsAvailable(t *testing.T) {
	t.Parallel()

	_, err := Find("nope")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cloudflare")
	assert.Contains(t, err.Error(), "speedtest")
	assert.Contains(t, err.Error(), "url")

	p, err := Find("CloudFlare")
	require.NoError(t, err)
	assert.Equal(t, "cloudflare", p.Name())
}

func TestCloudflareProvider(t *testing.T) {
	t.Parallel()

	p := Cloudflare{}
	assert.EqualValues(t, 100<<20, p.Cap())

	tgt, err := p.Resolve(Request{Bytes: 8 << 20})
	require.NoError(t, err)
	assert.Equal(t, "https://speed.cloudflare.com/__down?bytes=8388608", tgt.URL)

	tgt, err = p.Resolve(Request{Bytes: 15 << 20})
	require.NoError(t, err)
	assert.Contains(t, tgt.URL, fmt.Sprintf("bytes=%d", 20<<20), "cloudflare rejects requests between 10 and 20 MiB")

	tgt, err = p.Resolve(Request{Bytes: 500 << 20})
	require.NoError(t, err)
	assert.Contains(t, tgt.URL, fmt.Sprintf("bytes=%d", 100<<20), "cap must clamp requested size")

	sec, ok := p.Secondary(Request{Bytes: 8 << 20})
	require.True(t, ok)
	assert.Equal(t, OVHSecondaryURL, sec.URL)

	tgt, err = p.Resolve(Request{Bytes: 0})
	assert.Error(t, err)
	assert.Empty(t, tgt.URL)
}

func TestDirectURLProvider(t *testing.T) {
	t.Parallel()

	p := DirectURL{}
	_, err := p.Resolve(Request{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--speed-url")

	tgt, err := p.Resolve(Request{URL: "https://example.com/file.bin"})
	require.NoError(t, err)
	assert.Equal(t, "https://example.com/file.bin", tgt.URL)
	assert.Zero(t, p.Cap())
}

func TestSpeedtestRegionFilter(t *testing.T) {
	withFakeList(t, sampleList, http.StatusOK)
	withProbes(t, map[string]time.Duration{})

	tgt, err := Speedtest{}.Resolve(Request{Region: "PL"})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tgt.URL, "https://waw-"), tgt.URL)

	tgt, err = Speedtest{}.Resolve(Request{Region: "austria"})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tgt.URL, "https://vie-"), tgt.URL)

	_, err = Speedtest{}.Resolve(Request{Region: "moon"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "moon")
}

func TestSpeedtestPinnedIDOverridesRegion(t *testing.T) {
	withFakeList(t, sampleList, http.StatusOK)

	tgt, err := Speedtest{}.Resolve(Request{Region: "PL", ServerID: "200"})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tgt.URL, "https://vie-"), tgt.URL)

	_, err = Speedtest{}.Resolve(Request{ServerID: "999"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "id \"999\"")
}

func TestSpeedtestAutoPicksLowestRTT(t *testing.T) {
	withFakeList(t, sampleList, http.StatusOK)
	withProbes(t, map[string]time.Duration{
		"waw-1.test.net:8080": 50 * time.Millisecond,
		"vie-1.test.net:8080": 10 * time.Millisecond,
		"waw-2.test.net:8080": 30 * time.Millisecond,
	})

	tgt, err := Speedtest{}.Resolve(Request{})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tgt.URL, "https://vie-"), tgt.URL)
	assert.Contains(t, tgt.Label, "#200")
}

func TestSpeedtestFetchFailure(t *testing.T) {
	withFakeList(t, "boom", http.StatusInternalServerError)
	_, err := Speedtest{}.Resolve(Request{})
	assert.Error(t, err)
}

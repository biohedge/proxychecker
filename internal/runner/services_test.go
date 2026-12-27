package runner

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/engine"
	"github.com/stretchr/testify/require"
)

type serviceTransport func(*http.Request) (*http.Response, error)

func (f serviceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestServiceAssetAllowlist(t *testing.T) {
	require.Equal(t, "https://web.telegram.org/a/main.ab12.js", serviceAsset("Telegram", "<script defer src=\"main.ab12.js\"></script>"))
	require.Equal(t, "https://www.youtube.com/s/player/abcdef12/player_ias.vflset/en_US/base.js", serviceAsset("YouTube", "https:\\/\\/www.youtube.com\\/s\\/player\\/abcdef12\\/www-widgetapi.vflset/web.js"))
	for _, s := range []string{"<script src=\"https://evil.example/main.js\">", "<script src=\"//127.0.0.1/main.js\">", "<script src=\"../main.js\">", "<script src=\"main.js?token=secret\">"} {
		require.Empty(t, serviceAsset("Telegram", s))
	}
	require.Empty(t, serviceAsset("YouTube", "/s/player/../../private/"))
	require.Empty(t, serviceAsset("unknown", "main.js"))
}

func TestServiceMeasurementsBoundedAndIndependent(t *testing.T) {
	for _, name := range []string{"Telegram", "YouTube"} {
		t.Run(name, func(t *testing.T) {
			discovery := serviceDiscovery(name)
			body := "<script src=\"main.js\"></script>"
			if name == "YouTube" {
				body = "/s/player/abcdef12/www-widgetapi.vflset/web.js"
			}
			asset := serviceAsset(name, body)
			var calls int
			client := &http.Client{Transport: serviceTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				require.Empty(t, req.Header.Get("Authorization"))
				require.Empty(t, req.Header.Get("Cookie"))
				require.Equal(t, "identity", req.Header.Get("Accept-Encoding"))
				resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
				if calls == 1 {
					require.Equal(t, discovery, req.URL.String())
					resp.Body = io.NopCloser(strings.NewReader(body))
				} else {
					require.Equal(t, asset, req.URL.String())
					resp.Header.Set("Content-Type", "application/javascript; charset=utf-8")
					resp.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", 256<<10)))
					time.Sleep(time.Millisecond)
				}
				return resp, nil
			})}
			r := measureServiceWithClient(client, discovery, 128<<10, name)
			require.Equal(t, 2, calls)
			require.Equal(t, int64(128<<10), r.Bytes)
			require.Positive(t, r.Mbps)
			require.Equal(t, "OK", r.Status)
		})
	}
}

func TestServiceFailureIsNotZeroSpeed(t *testing.T) {
	c := &http.Client{Transport: serviceTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 403, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("denied"))}, nil
	})}
	r := measureServiceWithClient(c, serviceDiscovery("YouTube"), 1<<20, "YouTube")
	require.Equal(t, "HTTP 403", r.Status)
	require.Zero(t, r.Mbps)
	require.Equal(t, "NO TUNNEL", measureService(engine.Tunnel{}, time.Second, 1<<20, "Telegram").Status)
}

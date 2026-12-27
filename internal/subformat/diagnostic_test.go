package subformat

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/KOBRIjK/proxychecker/internal/safe"
	"github.com/stretchr/testify/require"
)

func TestRedactedResponses(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth":
			http.Error(w, "PRIVATE", 403)
		case "/deny":
			http.Error(w, "PRIVATE", 401)
		case "/expired":
			http.Error(w, "PRIVATE", 410)
		case "/rate":
			http.Error(w, "PRIVATE", 429)
		case "/html":
			_, _ = w.Write([]byte("<html>PRIVATE</html>"))
		case "/large":
			_, _ = w.Write([]byte(strings.Repeat("x", 2<<20+1)))
		case "/empty":
		case "/redirect":
			http.Redirect(w, r, "https://example.net/PRIVATE", 302)
		case "/same":
			http.Redirect(w, r, "/valid", 302)
		case "/loop":
			http.Redirect(w, r, "/loop", 302)
		case "/valid":
			if r.Referer() != "" || !strings.Contains(r.Header.Get("Accept"), "text/plain") {
				http.Error(w, "PRIVATE", 400)
				return
			}
			_, _ = w.Write([]byte("\ufeff" + base64Sub("\ufeff   "+wsLink)))
		}
	}))
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = safe.NoRedirect
	for path, code := range map[string]string{
		"/auth": "HTTP_403", "/deny": "HTTP_401", "/expired": "HTTP_410", "/rate": "HTTP_429",
		"/html": "HTML", "/large": "SIZE", "/empty": "EMPTY", "/redirect": "REDIRECT", "/same": "REDIRECT_SAME",
	} {
		_, err := resolve([]string{srv.URL + path + "?token=PRIVATE"}, client)
		require.Error(t, err)
		require.Contains(t, Describe(err), "["+code+"]")
		require.NotContains(t, Describe(err), "PRIVATE")
	}
	client.CheckRedirect = limitedRedirect
	for _, path := range []string{"/redirect", "/loop"} {
		_, err := resolve([]string{srv.URL + path}, client)
		require.ErrorIs(t, err, redirect)
	}
	for _, link := range []string{srv.URL + "/same?token=PRIVATE", srv.URL + "/valid#title", "happ://add/" + url.PathEscape(srv.URL+"/valid")} {
		nodes, err := resolve([]string{link}, client)
		require.NoError(t, err)
		require.Len(t, nodes, 1)
	}
}

func TestRedactedNetworkFailures(t *testing.T) {
	require.NotContains(t, Describe(errors.New("PRIVATE")), "PRIVATE")
	for err, want := range map[error]notice{safe.ErrNonPublic: blocked, safe.ErrDNS: dnsFailure, context.DeadlineExceeded: timedOut} {
		require.Equal(t, want, networkNotice(&url.Error{Op: "Get", URL: "PRIVATE", Err: err}, connection))
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, err := resolve([]string{srv.URL + "/PRIVATE"}, &http.Client{})
	require.ErrorIs(t, err, certificate)
}

func TestCheckRedirectBoundary(t *testing.T) {
	req, err := http.NewRequest("GET", "https://example.org/a", nil)
	require.NoError(t, err)
	for _, raw := range []string{"http://example.org/b", "https://example.org:8443/", "https://evil.example.org/", "https://u@example.org/"} {
		next, err := http.NewRequest("GET", raw, nil)
		require.NoError(t, err)
		require.ErrorIs(t, limitedRedirect(next, []*http.Request{req}), http.ErrUseLastResponse)
	}
}

func TestExtractProfile(t *testing.T) {
	const profile = `{"remarks":"Node\u001b\n","inbounds":[{"port":8080}],"outbounds":[
		{"protocol":"freedom"},
		{"protocol":"vless","settings":{"vnext":[{"address":"example.org","port":443,"users":[{"id":"PRIVATE","encryption":"none"}]}]},
		 "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"example.org"},"wsSettings":{"headers":{"Host":"cdn.example.org"},"path":"/ws"}}}
	]}`
	const flat = `{"outbounds":[{"protocol":"vless","settings":{"address":"example.org","port":443,"id":"PRIVATE"},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"example.org","password":"KEY"}}}]}`
	for _, input := range []string{profile, base64Encode(profile), "[" + profile + "]"} {
		nodes, err := parseBody([]byte(input))
		require.NoError(t, err)
		require.Len(t, nodes, 1)
		require.Equal(t, "Node", nodes[0].Name)
		require.Equal(t, "PRIVATE", nodes[0].Params["uuid"])
		require.Equal(t, "cdn.example.org", nodes[0].Params["host"])
	}
	nodes, err := parseBody([]byte("[" + profile + "," + flat + "]"))
	require.NoError(t, err)
	require.Len(t, nodes, 2)
	require.Equal(t, "KEY", nodes[1].Params["pbk"])
	for _, bad := range []string{
		strings.Replace(profile, `"tlsSettings":{`, `"tlsSettings":{"allowInsecure":true,`, 1),
		strings.Replace(profile, `"tls"`, `"none"`, 1),
		strings.Replace(flat, `"protocol"`, `"proxySettings":{"tag":"other"},"protocol"`, 1),
	} {
		nodes, err := parseBody([]byte(bad))
		require.NoError(t, err)
		require.Len(t, nodes, 1)
		require.NotEmpty(t, nodes[0].Rejection)
		require.NotContains(t, nodes[0].Rejection, "PRIVATE")
		require.True(t, nodes[0].Blocked)
	}
}

func TestXHTTPProfileImport(t *testing.T) {
	const input = `{"remarks":"XHTTP","outbounds":[{"protocol":"vless","settings":{"address":"example.org","port":443,"id":"PRIVATE"},"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"host":"example.org","path":"/x","mode":"stream-up","extra":{"noGRPCHeader":true}}}}]}`
	nodes, err := parseBody([]byte(input))
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Empty(t, nodes[0].Rejection)
	require.Equal(t, "xhttp", nodes[0].Params["type"])
	require.Equal(t, "/x", nodes[0].Params["path"])
	nodes, err = parseBody([]byte(strings.Replace(input, `"noGRPCHeader":true`, `"downloadSettings":{"address":"127.0.0.1"}`, 1)))
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.NotEmpty(t, nodes[0].Rejection)
	require.Empty(t, nodes[0].Params)
}

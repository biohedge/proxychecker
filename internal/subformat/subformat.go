package subformat

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/KOBRIjK/proxychecker/internal/safe"
)

type Format interface {
	Name() string
	Detect(body []byte) bool
	Parse(body []byte) ([]node.Node, error)
}

var All = []Format{ClassicVlessBase64{}}

const fetchTimeout = 15 * time.Second

const MaxNodes = 256
const MaxLink = 8192

func Resolve(inputs []string) ([]node.Node, error) {
	return resolve(inputs, safe.Client(fetchTimeout))
}

func resolve(inputs []string, client *http.Client) ([]node.Node, error) {
	var out []node.Node
	for _, in := range inputs {
		in = clean(in)
		if len(in) > MaxLink || len(out) >= MaxNodes {
			return nil, limit
		}
		if strings.HasPrefix(strings.ToLower(in), "happ://crypt") {
			return nil, encrypted
		}
		if strings.HasPrefix(strings.ToLower(in), "happ://add/") {
			in = in[len("happ://add/"):]
			if s := strings.ToLower(in); strings.HasPrefix(s, "https%3a%2f%2f") || strings.HasPrefix(s, "https:%2f%2f") {
				var err error
				if in, err = url.PathUnescape(in); err != nil {
					return nil, badLink
				}
			}
		}
		if strings.HasPrefix(strings.ToLower(in), "vless://") {
			n, err := ParseVlessLink(in)
			if err != nil {
				return nil, badNode
			}
			out = append(out, n)
			continue
		}
		body, err := fetch(client, in)
		if err != nil {
			return nil, err
		}
		ns, err := parseBody(body)
		if err != nil {
			return nil, err
		}
		if len(ns)+len(out) > MaxNodes {
			return nil, limit
		}
		out = append(out, ns...)
	}
	if len(out) == 0 {
		return nil, empty
	}
	return out, nil
}

func clean(s string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "\uFEFF"))
}

func parseBody(body []byte) ([]node.Node, error) {
	s := clean(string(body))
	if !strings.Contains(s, "://") && !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") {
		if decoded, ok := b64decode(strings.Join(strings.Fields(s), "")); ok {
			s = clean(decoded)
		}
	}
	switch {
	case s == "":
		return nil, empty
	case strings.HasPrefix(s, "<"):
		return nil, webpage
	case strings.HasPrefix(s, "["), strings.HasPrefix(s, "{"):
		return parseProfiles([]byte(s))
	case strings.HasPrefix(strings.ToLower(s), "happ://crypt"):
		return nil, encrypted
	}
	return parseLines(s)
}

func fetch(client *http.Client, rawURL string) ([]byte, error) {
	// A subscription can carry a local display label after #. Do not send it.
	rawURL, _, _ = strings.Cut(rawURL, "#")
	if !safe.HTTPS(rawURL) {
		return nil, badLink
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, badLink
	}
	req.Header.Set("User-Agent", "ProxyChecker/0.3.1 (VLESS)")
	req.Header.Set("Accept", "text/plain, application/octet-stream, application/json;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return nil, networkNotice(err, connection)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if to, err := resp.Location(); err == nil && sameOrigin(&http.Request{URL: to}, req) && resp.Request != nil && resp.Request.Response == nil {
			return nil, sameHost
		}
		return nil, redirect
	}
	if resp.StatusCode != http.StatusOK {
		return nil, httpNotice(resp.StatusCode)
	}
	const maxBody = 2 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, networkNotice(err, readFailure)
	}
	if len(body) > maxBody {
		return nil, large
	}
	return body, nil
}

type ClassicVlessBase64 struct{}

func (ClassicVlessBase64) Name() string { return "classic-base64-vless" }

func (ClassicVlessBase64) Detect(body []byte) bool {
	for _, line := range decodeLines(body) {
		if strings.HasPrefix(strings.ToLower(clean(line)), "vless://") {
			return true
		}
	}
	return false
}

func (ClassicVlessBase64) Parse(body []byte) ([]node.Node, error) {
	return parseLines(strings.Join(decodeLines(body), "\n"))
}

func parseLines(s string) ([]node.Node, error) {
	var nodes []node.Node
	var malformed bool
	for line := range strings.SplitSeq(strings.ReplaceAll(s, "\r", "\n"), "\n") {
		line = clean(line)
		if !strings.HasPrefix(strings.ToLower(line), "vless://") {
			continue
		}
		if len(line) > MaxLink {
			return nil, limit
		}
		n, err := ParseVlessLink(line)
		if err != nil {
			malformed = true
			continue
		}
		if len(nodes) >= MaxNodes {
			return nil, limit
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		if malformed {
			return nil, badNode
		}
		return nil, other
	}
	return nodes, nil
}

func decodeLines(body []byte) []string {
	s := clean(string(body))
	if !strings.Contains(s, "://") {
		s = strings.Join(strings.Fields(s), "")
		if dec, ok := b64decode(s); ok {
			s = dec
		}
	}
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' })
}

func b64decode(s string) (string, bool) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

func ParseVlessLink(raw string) (node.Node, error) {
	if len(raw) > MaxLink {
		return node.Node{}, errors.New("link too long")
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "vless" {
		return node.Node{}, errors.New("not a vless link")
	}
	if u.User == nil || u.User.Username() == "" {
		return node.Node{}, errors.New("missing user id")
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || port == "" {
		return node.Node{}, errors.New("missing address or port")
	}
	if pn, err := strconv.Atoi(port); err != nil || pn < 1 || pn > 65535 {
		return node.Node{}, errors.New("bad port")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return node.Node{}, errors.New("invalid link parameters")
	}
	params := make(map[string]string, len(query)+3)
	for k, v := range query {
		if len(v) != 1 {
			return node.Node{}, errors.New("duplicate link parameter")
		}
		if len(v) > 0 {
			params[k] = v[0]
		}
	}
	params["uuid"] = u.User.Username()
	params["address"] = host
	params["port"] = port
	name := node.Display(u.Fragment)
	if name == "" {
		name = node.Display(host)
	}
	return node.Node{Name: name, Protocol: "vless", Params: params}, nil
}

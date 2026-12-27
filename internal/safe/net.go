// Package safe validates the endpoints used outside a checked tunnel.
package safe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

var errEndpoint = errors.New("invalid or non-public endpoint")
var ErrDNS = errors.New("DNS resolution failed")
var ErrNonPublic = errors.New("non-public endpoint")

func Host(h string) (string, error) {
	if ip, err := netip.ParseAddr(h); err == nil && ip.Zone() == "" {
		return ip.Unmap().String(), nil
	}
	h, err := idna.Lookup.ToASCII(strings.TrimSuffix(h, "."))
	h = strings.ToLower(h)
	if err != nil || len(h) > 253 || !strings.Contains(h, ".") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".localhost") {
		return "", errEndpoint
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errEndpoint
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", errEndpoint
			}
		}
	}
	return h, nil
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, block := range reserved {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

// Resolve once, then use the vetted literal address for the actual connection.
func Resolve(ctx context.Context, h string) (string, error) {
	name, err := Host(h)
	if err != nil {
		return "", err
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	if err != nil || len(addrs) == 0 {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", ErrDNS
	}
	var pick string
	for _, ip := range addrs {
		if !Public(ip) {
			return "", ErrNonPublic
		}
		if pick == "" || ip.Unmap().Is4() {
			pick = ip.Unmap().String()
		}
	}
	return pick, nil
}

func Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errEndpoint
	}
	ip, err := Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip, port))
}

func HTTPS(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	_, err = Host(u.Hostname())
	return err == nil
}

func NoRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: NoRedirect, Transport: &http.Transport{
		DialContext: Dial, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10,
	}}
}

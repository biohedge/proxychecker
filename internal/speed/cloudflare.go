package speed

import (
	"errors"
	"fmt"

	"github.com/KOBRIjK/proxychecker/internal/safe"
)

const (
	CloudflareCap                 = 100 << 20
	cloudflareSmallRequestLimit   = 10 << 20
	cloudflareLargeRequestMinimum = 20 << 20
)

type Cloudflare struct{}

func (Cloudflare) Name() string { return "cloudflare" }
func (Cloudflare) Cap() int64   { return CloudflareCap }

func (Cloudflare) Resolve(req Request) (Target, error) {
	b := clamp(req.Bytes, CloudflareCap)
	if b <= 0 {
		return Target{}, errors.New("payload size must be positive")
	}
	targetBytes := cloudflareRequestBytes(b)
	return Target{
		URL:   fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", targetBytes),
		Label: "cloudflare",
	}, nil
}

func cloudflareRequestBytes(bytes int64) int64 {
	if bytes > cloudflareSmallRequestLimit && bytes < cloudflareLargeRequestMinimum {
		return cloudflareLargeRequestMinimum
	}
	return bytes
}

func (Cloudflare) Secondary(req Request) (Target, bool) {
	b := clamp(req.Bytes, CloudflareCap)
	if b <= 0 {
		return Target{}, false
	}
	return Target{
		URL:   OVHSecondaryURL,
		Label: "ovh",
	}, true
}

type DirectURL struct{}

func (DirectURL) Name() string { return "url" }
func (DirectURL) Cap() int64   { return 0 }

func (DirectURL) Resolve(req Request) (Target, error) {
	if !safe.HTTPS(req.URL) {
		return Target{}, errors.New("url provider requires a URL (--speed-url)")
	}
	return Target{URL: req.URL, Label: "custom HTTPS"}, nil
}

func (DirectURL) Secondary(req Request) (Target, bool) {
	return Cloudflare{}.Secondary(req)
}

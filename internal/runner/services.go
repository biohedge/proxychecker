package runner

import (
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/engine"
)

const (
	serviceMaxBytes = int64(3 << 20)
	discoveryLimit  = int64(256 << 10)
	serviceMinBytes = int64(128 << 10)
)

type ServiceResult struct {
	Mbps   float64
	Bytes  int64
	Status string
}

var (
	// Only relative, narrowly shaped public static JavaScript paths can be
	// discovered. No URLs, queries, traversal, redirects or executable code.
	telegramScript = regexp.MustCompile("(?i)<script[[:space:]][^>]{0,512}src[[:space:]]*=[[:space:]]*['\"](?:\\./|/a/)?(main(?:[.-][a-z0-9_-]+)*)\\.js['\"]")
	youtubePlayer  = regexp.MustCompile("/s/player/([a-fA-F0-9]{8})/")
)

func serviceDiscovery(name string) string {
	switch name {
	case "Telegram":
		return "https://web.telegram.org/a/"
	case "YouTube":
		return "https://www.youtube.com/iframe_api"
	}
	return ""
}

func serviceAsset(name, body string) string {
	switch name {
	case "Telegram":
		m := telegramScript.FindStringSubmatch(body)
		if len(m) == 2 && len(m[1]) <= 128 {
			return "https://web.telegram.org/a/" + m[1] + ".js"
		}
	case "YouTube":
		m := youtubePlayer.FindStringSubmatch(strings.ReplaceAll(body, "\\/", "/"))
		if len(m) == 2 {
			return "https://www.youtube.com/s/player/" + m[1] + "/player_ias.vflset/en_US/base.js"
		}
	}
	return ""
}

func serviceGET(client *http.Client, target string) (*http.Response, string) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, "INVALID"
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "ProxyChecker/0.3.3")
	resp, err := client.Do(req)
	if err != nil {
		return nil, probeFailure(err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		resp.Body.Close()
		return nil, "ENCODING"
	}
	return resp, ""
}

func measureService(tunnel engine.Tunnel, timeout time.Duration, budget int64, name string) ServiceResult {
	target := serviceDiscovery(name)
	if target == "" || budget <= 0 {
		return ServiceResult{}
	}
	budget = min(budget, serviceMaxBytes)
	client, cleanup, err := tunnelClient(tunnel, timeout, timeout+time.Duration(budget/(1<<20))*time.Second)
	if err != nil {
		return ServiceResult{Status: "NO TUNNEL"}
	}
	defer cleanup()
	return measureServiceWithClient(client, target, budget, name)
}

func measureServiceWithClient(client *http.Client, target string, budget int64, name string) ServiceResult {
	page, status := serviceGET(client, target)
	if page == nil {
		return ServiceResult{Status: status}
	}
	data, err := io.ReadAll(io.LimitReader(page.Body, discoveryLimit))
	page.Body.Close()
	if err != nil {
		return ServiceResult{Status: probeFailure(err)}
	}
	asset := serviceAsset(name, string(data))
	if asset == "" {
		return ServiceResult{Status: "NO ASSET"}
	}
	started := time.Now()
	resp, status := serviceGET(client, asset)
	if resp == nil {
		return ServiceResult{Status: status}
	}
	defer resp.Body.Close()
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch mediaType {
	case "application/javascript", "text/javascript", "application/x-javascript":
	default:
		return ServiceResult{Status: "NOT JS"}
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, budget))
	elapsed := time.Since(started)
	if n < min(budget, serviceMinBytes) || elapsed <= 0 {
		if err != nil {
			return ServiceResult{Bytes: n, Status: probeFailure(err)}
		}
		return ServiceResult{Bytes: n, Status: "SMALL"}
	}
	result := ServiceResult{Mbps: float64(n) * 8 / elapsed.Seconds() / 1e6, Bytes: n, Status: "OK"}
	if err != nil {
		result.Status = "PARTIAL"
	}
	return result
}

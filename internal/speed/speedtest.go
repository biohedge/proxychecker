package speed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/safe"
)

var (
	serverListURL string = defaultListURL
	listTimeout          = 5 * time.Second
	probeTimeout         = 2 * time.Second
)

const defaultListURL = "https://www.speedtest.net/api/js/servers"

func setListURL(u string) { serverListURL = u }

type ooklaServer struct {
	ID      string `json:"id"`
	Host    string `json:"host"`
	Name    string `json:"name"`
	Country string `json:"country"`
	CC      string `json:"cc"`
	Sponsor string `json:"sponsor"`
}

type Speedtest struct{}

func (Speedtest) Name() string { return "speedtest" }
func (Speedtest) Cap() int64   { return 0 }

var listClient = safe.Client(listTimeout)

var fetchServers = func(search string) ([]ooklaServer, error) {
	u, err := url.Parse(serverListURL)
	if err == nil {
		q := u.Query()
		q.Set("limit", "50")
		if search != "" {
			q.Set("search", search)
		}
		u.RawQuery = q.Encode()
	}
	resp, err := listClient.Get(u.String())
	if err != nil {
		return nil, fmt.Errorf("speedtest server list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("speedtest server list: status %d", resp.StatusCode)
	}
	var servers []ooklaServer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&servers); err != nil {
		return nil, fmt.Errorf("speedtest server list: %w", err)
	}
	if len(servers) > 50 {
		return nil, errors.New("oversized server list")
	}
	for _, srv := range servers {
		h, _, err := net.SplitHostPort(srv.Host)
		if err != nil || !safe.HTTPS("https://"+srv.Host) {
			return nil, errors.New("invalid speed test host")
		}
		if _, err := safe.Host(h); err != nil {
			return nil, errors.New("invalid hostname")
		}
	}
	return servers, nil
}

var probeServer = func(host string) time.Duration {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	conn, err := safe.Dial(ctx, "tcp", host)
	if err != nil {
		return time.Hour
	}
	conn.Close()
	return time.Since(start)
}

const probeConcurrency = 10

func probeBest(servers []ooklaServer) ooklaServer {
	rtts := make([]time.Duration, len(servers))
	sem := make(chan struct{}, probeConcurrency)
	var wg sync.WaitGroup
	for i := range servers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			rtts[i] = probeServer(servers[i].Host)
			<-sem
		}(i)
	}
	wg.Wait()
	best := 0
	for i := range servers {
		if rtts[i] < rtts[best] {
			best = i
		}
	}
	return servers[best]
}

func (s Speedtest) Resolve(req Request) (Target, error) {
	servers, err := fetchServers(req.Region)
	if err != nil {
		return Target{}, err
	}
	if req.ServerID != "" {
		if srv := findByID(servers, req.ServerID); srv != nil {
			return s.target(*srv), nil
		}
		return Target{}, fmt.Errorf("no speedtest server with id %q", req.ServerID)
	}
	candidates := filterByRegion(servers, req.Region)
	if len(candidates) == 0 && req.Region != "" {
		if servers, err = fetchServers(""); err != nil {
			return Target{}, err
		}
		candidates = filterByRegion(servers, req.Region)
	}
	if len(candidates) == 0 {
		if req.Region == "" {
			return Target{}, errors.New("speedtest returned no servers")
		}
		return Target{}, fmt.Errorf("no speedtest servers match region %q", req.Region)
	}
	best := candidates[0]
	if len(candidates) > 1 {
		best = probeBest(candidates)
	}
	return s.target(best), nil
}

func (Speedtest) target(srv ooklaServer) Target {
	return Target{
		URL:   fmt.Sprintf("https://%s/speedtest/random10000x10000.jpg?r=%d", srv.Host, rand.Int63()),
		Label: fmt.Sprintf("%s · %s · #%s", srv.Sponsor, srv.Name, srv.ID),
	}
}

func (s Speedtest) Secondary(req Request) (Target, bool) {
	return Cloudflare{}.Secondary(Request{Bytes: clamp(req.Bytes, CloudflareCap)})
}

func findByID(servers []ooklaServer, id string) *ooklaServer {
	for i := range servers {
		if servers[i].ID == id {
			return &servers[i]
		}
	}
	return nil
}

func filterByRegion(servers []ooklaServer, region string) []ooklaServer {
	var out []ooklaServer
	for _, s := range servers {
		if region == "" || matchesRegion(s, region) {
			out = append(out, s)
		}
	}
	return out
}

func matchesRegion(s ooklaServer, region string) bool {
	q := strings.ToLower(region)
	for _, field := range []string{s.CC, s.Country, s.Name, s.Sponsor} {
		if strings.Contains(strings.ToLower(field), q) {
			return true
		}
	}
	return false
}

package runner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/engine"
	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/KOBRIjK/proxychecker/internal/safe"
	"github.com/KOBRIjK/proxychecker/internal/speed"
)

const (
	StatusAlive       = "alive"
	StatusDead        = "dead"
	StatusUnstable    = "unstable"
	StatusBlocked     = "blocked"
	StatusUnsupported = "unsupported"

	DefaultTargetURL = "https://www.gstatic.com/generate_204"

	tcpPingTimeout = 3 * time.Second
)

type Result struct {
	Node        node.Node
	Status      string
	TCPPing     time.Duration
	Latency     time.Duration
	Jitter      time.Duration
	JitterPairs int
	Attempts    int
	Successes   int
	HTTPGood    int
	SpeedMbps   float64
	Telegram    ServiceResult
	YouTube     ServiceResult
	Err         string
}

type Options struct {
	WaveSize      int
	Timeout       time.Duration
	SpeedBytes    int64
	TargetURL     string
	Targets       []string
	Attempts      int
	Speed         speed.Target
	SpeedSecond   *speed.Target
	ServiceSpeed  bool
	Progress      func(phase string, done, total int)
	OnSpeedDetail func(nodeName string, doneBytes, totalBytes int64, mbps float64)
}

func DefaultOptions() Options {
	return Options{
		WaveSize:   25,
		Timeout:    8 * time.Second,
		SpeedBytes: 15 << 20,
		TargetURL:  DefaultTargetURL,
		Targets: []string{
			DefaultTargetURL,
			"https://www.cloudflare.com/cdn-cgi/trace",
			"https://www.wikipedia.org/",
		},
		Attempts:     5,
		ServiceSpeed: true,
		Speed:        speed.Target{URL: fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", int64(15<<20)), Label: "cloudflare"},
	}
}

type probeFunc func(tunnel engine.Tunnel, targetURL string) (status int, latency time.Duration, err error)
type downloadResult struct {
	bytes       int64
	sampleBytes int64
	elapsed     time.Duration
}

type downloadFunc func(tunnel engine.Tunnel, url string, maxBytes int64, onBytes func(n int64)) (downloadResult, error)
type findFunc func(n node.Node) (engine.Engine, error)

type progressCounter struct {
	mu    sync.Mutex
	fn    func(phase string, done, total int)
	phase string
	total int
	done  int
}

func (p *progressCounter) start() {
	if p.fn == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fn(p.phase, p.done, p.total)
}

func (p *progressCounter) tick() {
	if p.fn == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done++
	p.fn(p.phase, p.done, p.total)
}

func Run(nodes []node.Node, opts Options) []Result {
	pool, prepared, err := engine.Open(nodes, opts.WaveSize, opts.Timeout)
	if err != nil {
		out := make([]Result, len(nodes))
		for i, n := range nodes {
			out[i] = Result{Node: n, Status: StatusUnsupported, Err: "Xray initialization failed"}
		}
		return out
	}
	defer pool.Close()
	results := availabilityWith(prepared, opts, pool.Find, probeTunnel(opts.Timeout))
	if opts.SpeedBytes > 0 {
		speedPhaseWith(results, opts, pool.Find, downloadTunnel(opts.Timeout))
	}
	return Rank(results)
}

func availabilityWith(nodes []node.Node, opts Options, find findFunc, probe probeFunc) []Result {
	results := make([]Result, len(nodes))
	type job struct {
		idx int
		eng engine.Engine
	}
	jobs := make(chan job)
	var wg sync.WaitGroup
	pc := &progressCounter{fn: opts.Progress, phase: "availability", total: len(nodes)}
	pc.start()

	wave := opts.WaveSize
	if wave < 1 {
		wave = 1
	}
	for range wave {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				n := nodes[j.idx]
				r := Result{Node: n}
				if ep := endpoint(n); ep != "" {
					r.TCPPing, _ = tcpPing(ep)
				}
				addr, stop, err := j.eng.Start(n)
				if err != nil {
					r.Status, r.Err = StatusDead, err.Error()
					if n.Rejection != "" {
						r.Status, r.Err = StatusUnsupported, n.Rejection
						if n.Rejection == "DNS resolution failed" || n.Rejection == "DNS timeout" {
							r.Status = StatusDead
						}
					}
					if errors.Is(err, engine.ErrBlocked) {
						r.Status = StatusBlocked
					}
					results[j.idx] = r
					pc.tick()
					continue
				}
				sampleAvailability(&r, addr, opts, probe)
				stop()
				results[j.idx] = r
				pc.tick()
			}
		}()
	}

	for i, n := range nodes {
		eng, err := find(n)
		if err != nil {
			results[i] = Result{Node: n, Status: StatusUnsupported, Err: err.Error()}
			pc.tick()
			continue
		}
		jobs <- job{idx: i, eng: eng}
	}
	close(jobs)
	wg.Wait()
	return results
}

func speedPhaseWith(results []Result, opts Options, find findFunc, download downloadFunc) {
	aliveCount := 0
	for _, r := range results {
		if r.Status == StatusAlive || r.Status == StatusUnstable || (opts.ServiceSpeed && r.Attempts > 0) {
			aliveCount++
		}
	}
	if aliveCount == 0 {
		if opts.Progress != nil {
			opts.Progress("speed", 0, 0)
		}
		return
	}

	pc := &progressCounter{fn: opts.Progress, phase: "speed", total: aliveCount}
	pc.start()
	for i := range results {
		r := &results[i]
		if r.Status != StatusAlive && r.Status != StatusUnstable && !(opts.ServiceSpeed && r.Attempts > 0) {
			continue
		}
		eng, err := find(r.Node)
		if err != nil {
			r.Err = err.Error()
			pc.tick()
			continue
		}
		addr, stop, err := eng.Start(r.Node)
		if err != nil {
			r.Err = err.Error()
			pc.tick()
			continue
		}
		if r.Status == StatusAlive || r.Status == StatusUnstable {
			hook := speedDetailHook(r.Node.Name, opts.SpeedBytes, opts.OnSpeedDetail)
			measurement, derr := measureSpeedWith(download, addr, opts, hook)
			reportSpeedDetail(opts.OnSpeedDetail, r.Node.Name, measurement.bytes, opts.SpeedBytes, 0)
			sampleBytes := measurement.sampleBytes
			if sampleBytes == 0 {
				sampleBytes = measurement.bytes
			}
			if derr == nil && measurement.elapsed > 0 && sampleBytes > 0 {
				r.SpeedMbps = float64(sampleBytes) * 8 / measurement.elapsed.Seconds() / 1e6
			} else if derr != nil {
				if r.Err == "" {
					r.Err = "speed test failed"
				} else {
					r.Err += "; speed failed"
				}
			}
		}
		if opts.ServiceSpeed {
			r.Telegram = measureService(addr, opts.Timeout, opts.SpeedBytes, "Telegram")
			r.YouTube = measureService(addr, opts.Timeout, opts.SpeedBytes, "YouTube")
		}
		stop()
		pc.tick()
	}
}

func measureSpeed(download downloadFunc, addr engine.Tunnel, opts Options) (downloadResult, error) {
	return measureSpeedWith(download, addr, opts, nil)
}

func measureSpeedWith(download downloadFunc, addr engine.Tunnel, opts Options, onBytes func(n int64)) (downloadResult, error) {
	result, err := download(addr, opts.Speed.URL, opts.SpeedBytes, onBytes)
	if err != nil && result.bytes == 0 && opts.SpeedSecond != nil {
		result, err = download(addr, opts.SpeedSecond.URL, opts.SpeedBytes, onBytes)
	}
	if result.bytes > 0 {
		err = nil
	}
	return result, err
}

const (
	detailInterval  = 200 * time.Millisecond
	warmupByteLimit = int64(1 << 20)
)

func warmupBytes(maxBytes int64) int64 {
	if maxBytes <= 0 {
		return 0
	}
	return min(warmupByteLimit, maxBytes/10)
}

func speedDetailHook(name string, total int64, fn func(string, int64, int64, float64)) func(n int64) {
	var mu sync.Mutex
	var lastSent int64
	var last time.Time
	return func(n int64) {
		if fn == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		mbps := 0.0
		if !last.IsZero() {
			if dt := now.Sub(last).Seconds(); dt > 0 {
				mbps = float64(n-lastSent) * 8 / dt / 1e6
			}
		}
		last, lastSent = now, n
		fn(name, n, total, mbps)
	}
}

func reportSpeedDetail(fn func(string, int64, int64, float64), name string, done, total int64, mbps float64) {
	if fn != nil {
		fn(name, done, total, mbps)
	}
}

func Rank(results []Result) []Result {
	out := make([]Result, len(results))
	copy(out, results)
	sorted := make([]Result, 0, len(out))
	for _, s := range []string{StatusAlive, StatusUnstable, StatusDead, StatusUnsupported, StatusBlocked} {
		group := make([]Result, 0)
		for _, r := range out {
			if r.Status == s {
				group = append(group, r)
			}
		}
		sortGroup(group)
		sorted = append(sorted, group...)
	}
	return sorted
}

func sortGroup(group []Result) {
	slices.SortStableFunc(group, func(a, b Result) int {
		if n := cmp.Compare(b.SuccessRate(), a.SuccessRate()); n != 0 {
			return n
		}
		if n := cmp.Compare(a.Latency, b.Latency); n != 0 {
			return n
		}
		if n := cmp.Compare(a.Jitter, b.Jitter); n != 0 {
			return n
		}
		return cmp.Compare(b.SpeedMbps, a.SpeedMbps)
	})
}

func endpoint(n node.Node) string {
	host, port := n.Params["address"], n.Params["port"]
	if host == "" || port == "" {
		return ""
	}
	return net.JoinHostPort(host, port)
}

func tcpPing(addr string) (time.Duration, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, tcpPingTimeout)
	if err != nil {
		return 0, err
	}
	conn.Close()
	return time.Since(start), nil
}

func deadResult(n node.Node, err error) Result {
	return Result{Node: n, Status: StatusDead, Err: err.Error()}
}

func probeTunnel(timeout time.Duration) probeFunc {
	return func(tunnel engine.Tunnel, targetURL string) (int, time.Duration, error) {
		client, cleanup, err := tunnelClient(tunnel, timeout, timeout)
		if err != nil {
			return 0, 0, err
		}
		defer cleanup()

		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if !safe.HTTPS(targetURL) {
			return 0, 0, errors.New("HTTPS probe required")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return 0, 0, err
		}
		resp, err := client.Do(req)
		latency := time.Since(start)
		if err != nil {
			return 0, latency, err
		}
		defer resp.Body.Close()
		// Measuring the headers is sufficient. Close the body without downloading it.
		return resp.StatusCode, latency, nil
	}
}

func downloadTunnel(timeout time.Duration) downloadFunc {
	return func(tunnel engine.Tunnel, url string, maxBytes int64, onBytes func(n int64)) (downloadResult, error) {
		budget := timeout + time.Duration(maxBytes/(1<<20))*time.Second
		client, cleanup, err := tunnelClient(tunnel, timeout, budget)
		if err != nil {
			return downloadResult{}, err
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		if !safe.HTTPS(url) {
			return downloadResult{}, errors.New("HTTPS target required")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return downloadResult{}, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return downloadResult{}, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return downloadResult{}, fmt.Errorf("speed test returned status %d", resp.StatusCode)
		}
		result, err := readDownloadBody(resp.Body, maxBytes, onBytes)
		if result.bytes > 0 {
			return result, nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return result, err
		}
		return result, nil
	}
}

func readDownloadBody(body io.Reader, maxBytes int64, onBytes func(n int64)) (downloadResult, error) {
	bodyStart := time.Now()
	reader := &progressReader{r: io.LimitReader(body, maxBytes), fn: onBytes}
	warmup := warmupBytes(maxBytes)
	warmupN, err := io.Copy(io.Discard, io.LimitReader(reader, warmup))
	if err != nil {
		return downloadResult{bytes: reader.total, elapsed: time.Since(bodyStart)}, err
	}
	if warmupN < warmup {
		return downloadResult{bytes: reader.total, elapsed: time.Since(bodyStart)}, nil
	}

	sampleStart := time.Now()
	sampleN, err := io.Copy(io.Discard, io.LimitReader(reader, maxBytes-warmup))
	result := downloadResult{
		bytes:       reader.total,
		sampleBytes: sampleN,
		elapsed:     time.Since(sampleStart),
	}
	if sampleN == 0 {
		result.elapsed = time.Since(bodyStart)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return result, err
	}
	return result, nil
}

type progressReader struct {
	r        io.Reader
	fn       func(n int64)
	total    int64
	lastEmit time.Time
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.total += int64(n)
	if p.fn != nil && n > 0 {
		now := time.Now()
		if p.lastEmit.IsZero() || now.Sub(p.lastEmit) >= detailInterval {
			p.lastEmit = now
			p.fn(p.total)
		}
	}
	return n, err
}

func tunnelClient(t engine.Tunnel, headerTimeout, total time.Duration) (*http.Client, func(), error) {
	if t.DialContext == nil {
		return nil, nil, errors.New("tunnel unavailable")
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: t.DialContext, DisableKeepAlives: true,
			TLSHandshakeTimeout: headerTimeout, ResponseHeaderTimeout: headerTimeout,
			MaxResponseHeaderBytes: 64 << 10, DisableCompression: true,
		},
		CheckRedirect: safe.NoRedirect,
		Timeout:       total,
	}
	return client, func() { client.CloseIdleConnections() }, nil
}

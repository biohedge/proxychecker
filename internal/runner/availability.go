package runner

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/engine"
)

func sampleAvailability(r *Result, tunnel engine.Tunnel, opts Options, probe probeFunc) {
	targets := opts.Targets
	if len(targets) == 0 {
		targets = []string{opts.TargetURL}
	}
	repeats := max(1, min(opts.Attempts, 5))
	r.Attempts = repeats * len(targets)
	times := make([]time.Duration, 0, r.Attempts)
	previous := make([]time.Duration, len(targets))
	var variation time.Duration
	var notes []string
	for range repeats {
		for j, target := range targets {
			code, elapsed, err := probe(tunnel, target)
			var note string
			switch {
			case err != nil:
				note = probeFailure(err)
				previous[j] = 0
			case code < 200 || code > 599:
				note = fmt.Sprintf("unexpected status %d", code)
				previous[j] = 0
			default:
				// A validated HTTPS response proves tunnel connectivity even when
				// the service declines the HTTP request. Track 2xx separately.
				r.Successes++
				if code < 300 {
					r.HTTPGood++
				} else {
					note = fmt.Sprintf("HTTP %d", code)
				}
				elapsed = max(elapsed, time.Nanosecond)
				if previous[j] > 0 {
					diff := elapsed - previous[j]
					if diff < 0 {
						diff = -diff
					}
					variation += diff
					r.JitterPairs++
				}
				previous[j] = elapsed
				times = append(times, elapsed)
			}
			if note != "" {
				u, _ := url.Parse(target)
				host := ""
				if u != nil {
					switch u.Hostname() {
					case "www.gstatic.com":
						host = "Google: "
					case "www.cloudflare.com":
						host = "Cloudflare: "
					case "www.wikipedia.org":
						host = "Wikipedia: "
					}
				}
				note = host + note
				if !slices.Contains(notes, note) {
					notes = append(notes, note)
				}
			}
		}
	}
	r.Err = strings.Join(notes, "; ")
	switch {
	case r.Successes == 0:
		r.Status = StatusDead
	case r.Successes == r.Attempts && r.HTTPGood > 0:
		r.Status = StatusAlive
	default:
		r.Status = StatusUnstable
	}
	if len(times) == 0 {
		return
	}
	if r.JitterPairs > 0 {
		r.Jitter = variation / time.Duration(r.JitterPairs)
	}
	slices.Sort(times)
	m := len(times) / 2
	r.Latency = times[m]
	if len(times)%2 == 0 {
		r.Latency = times[m-1] + (times[m]-times[m-1])/2
	}
}

func probeFailure(err error) string {
	var cert *tls.CertificateVerificationError
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "HTTPS timeout"
	case errors.As(err, &cert):
		return "HTTPS certificate rejected"
	default:
		return "HTTPS connection failed"
	}
}

func (r Result) SuccessRate() int {
	if r.Attempts == 0 {
		return 0
	}
	return 100 * r.Successes / r.Attempts
}

package ui

import (
	"regexp"
	"strings"
	"testing"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/KOBRIjK/proxychecker/internal/runner"
	"github.com/stretchr/testify/assert"
)

func TestRenderPlainTable(t *testing.T) {
	t.Parallel()

	results := []runner.Result{
		{Node: node.Node{Name: "de-fast-01"}, Status: runner.StatusAlive, TCPPing: 21 * 1000000, Latency: 42 * 1000000, SpeedMbps: 87.34, Telegram: runner.ServiceResult{Mbps: 12.3, Status: "OK"}, YouTube: runner.ServiceResult{Status: "HTTP 403"}},
		{Node: node.Node{Name: "us-west-2"}, Status: runner.StatusAlive, Latency: 118 * 1000000, SpeedMbps: 31.9},
		{Node: node.Node{Name: "old-broken"}, Status: runner.StatusDead, Err: "connection refused"},
		{Node: node.Node{Name: "mystery"}, Status: runner.StatusUnsupported, Err: "unsupported protocol: amnezia"},
	}

	var sb strings.Builder
	RenderPlain(&sb, results)

	expected := strings.Join([]string{
		"SERVER TCP MEDIAN JITTER SUCCESS 2XX SPEED TELEGRAM WEB YOUTUBE WEB STATUS",
		"de-fast-01 21ms 42ms - - - 87.3 Mbps 12.3 Mbps HTTP 403 ALIVE",
		"us-west-2 - 118ms - - - 31.9 Mbps - - ALIVE",
		"old-broken - - - - - - - - DEAD (connection refused)",
		"mystery - - - - - - - - UNSUPPORTED (unsupported protocol: amnezia)",
	}, "\n")
	got := normalize(sb.String())
	assert.Equal(t, expected, got)
}

func normalize(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i, l := range lines {
		lines[i] = spaceRe.ReplaceAllString(l, " ")
	}
	return strings.Join(lines, "\n")
}

var spaceRe = regexp.MustCompile(`\s+`)

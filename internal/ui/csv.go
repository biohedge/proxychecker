package ui

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/KOBRIjK/proxychecker/internal/runner"
)

func csvLabel(s string) string {
	s = node.Display(s)
	if strings.HasPrefix(s, "=") || strings.HasPrefix(s, "+") || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "@") {
		return "'" + s
	}
	return s
}

func RenderCSV(w io.Writer, results []runner.Result) error {
	c := csv.NewWriter(w)
	c.UseCRLF = true
	if err := c.Write([]string{"server", "tcp_ms", "median_ms", "jitter_ms", "https_replies", "http_2xx", "attempts", "speed_mbps", "telegram_web_mbps", "telegram_bytes", "telegram_status", "youtube_web_mbps", "youtube_bytes", "youtube_status", "status", "reason"}); err != nil {
		return err
	}
	f := func(x float64) string {
		if x <= 0 {
			return ""
		}
		return strconv.FormatFloat(x, 'f', 3, 64)
	}
	for _, r := range results {
		tcp := f(float64(r.TCPPing.Milliseconds()))
		median := f(float64(r.Latency.Milliseconds()))
		jitter := ""
		if r.JitterPairs > 0 {
			jitter = strconv.FormatInt(r.Jitter.Milliseconds(), 10)
		}
		if err := c.Write([]string{csvLabel(r.Node.Name), tcp, median, jitter, strconv.Itoa(r.Successes), strconv.Itoa(r.HTTPGood), strconv.Itoa(r.Attempts), f(r.SpeedMbps), f(r.Telegram.Mbps), strconv.FormatInt(r.Telegram.Bytes, 10), csvLabel(r.Telegram.Status), f(r.YouTube.Mbps), strconv.FormatInt(r.YouTube.Bytes, 10), csvLabel(r.YouTube.Status), r.Status, csvLabel(r.Err)}); err != nil {
			return err
		}
	}
	c.Flush()
	return c.Error()
}

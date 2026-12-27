package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/KOBRIjK/proxychecker/internal/runner"
	"github.com/KOBRIjK/proxychecker/internal/safe"
	"github.com/KOBRIjK/proxychecker/internal/speed"
	"github.com/KOBRIjK/proxychecker/internal/subformat"
	"github.com/KOBRIjK/proxychecker/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/term"
)

var version = "dev"

func main() {
	interactive := term.IsTerminal(int(os.Stdin.Fd()))
	code := run(interactive)
	if interactive && len(os.Args) == 1 {
		fmt.Fprint(os.Stderr, "\nНажмите Enter для выхода.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(code)
}

func readInput(interactive bool) (string, error) {
	var data []byte
	var err error
	if interactive {
		fmt.Fprint(os.Stderr, "Вставьте HTTPS-подписку или ссылку VLESS и нажмите Enter (ввод скрыт) > ")
		data, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
	} else {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, subformat.MaxLink+3))
	}
	defer clear(data)
	raw := strings.TrimSpace(string(data))
	if err != nil || len(raw) == 0 || len(raw) > subformat.MaxLink || strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("expected a single link, up to 8192 bytes")
	}
	return raw, nil
}

func run(interactive bool) int {
	flags := flag.NewFlagSet("proxychecker", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // Never echo malformed flags or secrets.
	wave := flags.Int("wave-size", 6, "parallel availability checks (1-16)")
	mb := flags.Int("speed-mb", 3, "MiB per live node, 0 to skip, maximum 100")
	services := flags.Bool("service-speed", true, "measure official Telegram and YouTube web assets (up to 3 MiB each)")
	csvPath := flags.String("csv", "", "optional results CSV file (must not already exist)")
	timeout := flags.Duration("timeout", 8*time.Second, "per request timeout (1s to 60s)")
	provider := flags.String("speed-provider", "cloudflare", "cloudflare, speedtest or url")
	region := flags.String("speed-region", "", "Ookla region filter")
	server := flags.String("speed-server", "", "Ookla server ID")
	target := flags.String("speed-url", "", "public HTTPS download, no secrets")
	backup := flags.String("speed-fallback-url", speed.OVHSecondaryURL, "public HTTPS backup, no secrets")
	diagnose := flags.Bool("diagnose", false, "check subscription only, without contacting any nodes or printing their names")
	follow := flags.Bool("follow-same-origin", false, "allow up to three HTTPS redirects within the original host and port")
	showVersion := flags.Bool("version", false, "show version")
	flags.Usage = func() {}
	err := flags.Parse(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Println("ProxyChecker [options]   Enter a subscription at the hidden prompt or via stdin.")
		flags.SetOutput(os.Stdout)
		flags.PrintDefaults()
		return 0
	}
	if err != nil || flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Invalid options. Use -help. Never put subscription links in arguments.")
		return 2
	}
	if *showVersion {
		fmt.Println(version)
		return 0
	}
	if *wave < 1 || *wave > 16 || *mb < 0 || *mb > 100 || *timeout < time.Second || *timeout > time.Minute ||
		!safe.HTTPS(*backup) || (*target != "" && !safe.HTTPS(*target)) {
		fmt.Fprintln(os.Stderr, "Invalid limits or unsafe download URL. See -help.")
		return 2
	}
	if *target != "" {
		*provider = "url"
	}
	prov, err := speed.Find(*provider)
	if err != nil || (*mb > 0 && prov.Name() == "url" && *target == "") {
		fmt.Fprintln(os.Stderr, "Invalid speed provider or missing HTTPS target.")
		return 2
	}
	raw, err := readInput(interactive)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	nodes, err := subformat.Read(raw, *follow)
	if err != nil {
		fmt.Fprintln(os.Stderr, subformat.Describe(err))
		return 1
	}
	if *diagnose {
		fmt.Fprintf(os.Stdout, "[OK] Прочитано записей VLESS: %d. Соединения с узлами не проверялись.\n", len(nodes))
		return 0
	}
	opts := runner.DefaultOptions()
	opts.WaveSize, opts.Timeout, opts.SpeedBytes = *wave, *timeout, int64(*mb)<<20
	opts.ServiceSpeed = *services
	if opts.SpeedBytes > 0 {
		req := speed.Request{Region: *region, ServerID: *server, URL: *target, Bytes: opts.SpeedBytes}
		opts.Speed, err = prov.Resolve(req)
		if err != nil || !safe.HTTPS(opts.Speed.URL) {
			fmt.Fprintln(os.Stderr, "Cannot prepare HTTPS speed test.")
			return 1
		}
		opts.SpeedSecond = &speed.Target{URL: *backup, Label: "fallback"}
	}
	if interactive && term.IsTerminal(int(os.Stdout.Fd())) {
		results, err := runTUI(nodes, opts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Terminal error.")
			return 1
		}
		fmt.Println(ui.FinalTable(results))
		return saveCSV(*csvPath, results)
	}
	results := runner.Run(nodes, opts)
	ui.RenderPlain(os.Stdout, results)
	return saveCSV(*csvPath, results)
}

func saveCSV(path string, results []runner.Result) int {
	if path == "" {
		return 0
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot create CSV (existing file is never overwritten).")
		return 1
	}
	err = ui.RenderCSV(f, results)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		fmt.Fprintln(os.Stderr, "CSV write failed.")
		return 1
	}
	return 0
}

func runTUI(nodes []node.Node, opts runner.Options) ([]runner.Result, error) {
	m, _ := ui.New(nodes, opts)
	p := tea.NewProgram(m, tea.WithAltScreen())
	final, err := p.Run()
	if err != nil {
		return nil, err
	}
	tm, ok := final.(ui.Model)
	if !ok {
		return nil, fmt.Errorf("unexpected model type %T", final)
	}
	return tm.Results(), nil
}

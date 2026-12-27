package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/KOBRIjK/proxychecker/internal/node"
	"github.com/KOBRIjK/proxychecker/internal/runner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type phaseMsg struct {
	phase string
	done  int
	total int
}

type doneMsg struct {
	results []runner.Result
	err     error
}

type speedDetailMsg struct {
	name  string
	done  int64
	total int64
	mbps  float64
}

type tickMsg struct{}

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

const spinnerInterval = 120 * time.Millisecond

func tickCmd() tea.Cmd {
	return tea.Tick(spinnerInterval, func(time.Time) tea.Msg { return tickMsg{} })
}

type Model struct {
	ch    chan tea.Msg
	opts  runner.Options
	count int

	width      int
	phase      string
	frame      int
	availDone  int
	availTotal int
	speedDone  int
	speedTotal int
	curName    string
	curDone    int64
	curTotal   int64
	curMbps    float64
	curActive  bool
	results    []runner.Result
	runErr     error
	quitting   bool
}

var (
	titleStyle    = lipgloss.NewStyle().Bold(true)
	barFill       = lipgloss.NewStyle().Foreground(lipgloss.Color("46"))
	barEmpty      = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	dimStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("241"))
	okStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("46"))
	speedColStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("51"))
)

func New(nodes []node.Node, opts runner.Options) (Model, tea.Cmd) {
	ch := make(chan tea.Msg, 256)
	go func() {
		optsCopy := opts
		progress := func(phase string, done, total int) {
			defer func() { _ = recover() }()
			ch <- phaseMsg{phase: phase, done: done, total: total}
		}
		optsCopy.Progress = progress
		optsCopy.OnSpeedDetail = func(name string, done, total int64, mbps float64) {
			defer func() { _ = recover() }()
			ch <- speedDetailMsg{name: name, done: done, total: total, mbps: mbps}
		}
		res := runner.Run(nodes, optsCopy)
		defer func() { _ = recover() }()
		ch <- doneMsg{results: res}
		close(ch)
	}()
	m := Model{ch: ch, opts: opts, count: len(nodes)}
	return m, tea.Batch(listenCmd(ch), tickCmd())
}

func listenCmd(ch <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return doneMsg{}
		}
		return msg
	}
}

func (m Model) Init() tea.Cmd { return tea.Batch(listenCmd(m.ch), tickCmd()) }

func (m Model) Results() []runner.Result { return m.results }

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.String() == "q" || msg.String() == "ctrl+c" {
			m.quitting = true
			return m, tea.Quit
		}
	case tickMsg:
		m.frame = (m.frame + 1) % len(spinnerFrames)
		return m, tickCmd()
	case tea.WindowSizeMsg:
		m.width = msg.Width
	case phaseMsg:
		switch msg.phase {
		case "availability":
			m.availDone, m.availTotal = msg.done, msg.total
		case "speed":
			m.phase = "speed"
			m.speedDone, m.speedTotal = msg.done, msg.total
		default:
			m.availDone, m.availTotal = msg.done, msg.total
		}
		if m.phase == "" {
			m.phase = msg.phase
		}
		return m, listenCmd(m.ch)
	case speedDetailMsg:
		m.curName, m.curDone, m.curTotal, m.curMbps = msg.name, msg.done, msg.total, msg.mbps
		m.curActive = true
		if msg.done >= msg.total && msg.total > 0 {
			m.curActive = false
		}
		return m, listenCmd(m.ch)
	case doneMsg:
		m.results = msg.results
		m.runErr = msg.err
		return m, tea.Quit
	}
	return m, nil
}

func (m Model) View() string {
	if m.quitting {
		return "\nInterrupted.\n"
	}
	var b strings.Builder
	b.WriteString(titleStyle.Render("proxychecker") + fmt.Sprintf("  %d servers\n\n", m.count))

	if m.availTotal > 0 {
		b.WriteString(m.line("Availability", m.availDone, m.availTotal))
	}
	if m.speedTotal > 0 || m.phase == "speed" {
		b.WriteString("\n")
		b.WriteString(m.line("Speed", m.speedDone, m.speedTotal))
	}
	if m.curActive && m.results == nil {
		b.WriteString("\n")
		sp := dimStyle.Render(spinnerFrames[m.frame])
		name := truncate(node.Display(m.curName), 40)
		label := node.Display(m.opts.Speed.Label)
		b.WriteString(fmt.Sprintf("  %s %s · %s · %.1f/%.1f MiB", sp, name, label, mib(m.curDone), mib(m.curTotal)))
		if m.curMbps > 0 {
			b.WriteString(speedColStyle.Render(fmt.Sprintf("  %.1f Mbps", m.curMbps)))
		}
	}
	if m.phase == "" && m.availTotal == 0 {
		b.WriteString(dimStyle.Render("\nStarting...\n"))
	}
	b.WriteString(dimStyle.Render("\nq — quit"))
	return b.String()
}

func mib(b int64) float64 { return float64(b) / (1 << 20) }

func (m Model) line(label string, done, total int) string {
	const w = 30
	filled := 0
	if total > 0 {
		filled = done * w / total
	}
	bar := barFill.Render(strings.Repeat("█", filled)) + barEmpty.Render(strings.Repeat("░", w-filled))
	tail := ""
	if total > 0 && done >= total {
		tail = okStyle.Render(" ✓")
	}
	return fmt.Sprintf("%-14s%s %d/%d%s", label, bar, done, total, tail)
}

func FinalTable(results []runner.Result) string {
	var b strings.Builder
	RenderPlain(&b, results)
	return b.String()
}

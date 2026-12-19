package main

import (
	"github.com/tyzero-security/tyrecon/internal/i18n"
	"hash/fnv"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Motion: three small things move, and only while they mean something. The start screen glints,
// a scan shows a live radar, and results appear in a short cascade. Typing and navigating never
// animate. TYRECON_NO_MOTION=1 (or NO_MOTION) turns all of it off.

const (
	frameStep = 60 * time.Millisecond
	cHot      = lipgloss.Color("#e6fbff") // the glint: the brightest tone, used only by moving light
)

type animTickMsg struct{}

func animTick() tea.Cmd { return tea.Tick(frameStep, func(time.Time) tea.Msg { return animTickMsg{} }) }

// motionAllowed reads the opt-out from the environment.
func motionAllowed() bool {
	return os.Getenv("TYRECON_NO_MOTION") == "" && os.Getenv("NO_MOTION") == ""
}

// animating says whether the screen needs more frames. Settled screens cost nothing.
func (m tuiModel) animating() bool {
	switch m.state {
	case stInput, stAnalyst, stRunning:
		return true
	case stDone:
		return m.frame-m.doneAt < cascadeFrames+2
	}
	return false
}

// ---- the glint on the wordmark ----

// sweepPos is where the slanted glint is. It crosses the logo in about two seconds, then rests.
func (m tuiModel) sweepPos() int {
	if !m.motion {
		return -100
	}
	return (m.frame*3)%220 - 30
}

// ---- decode: new log text resolves from noise in a quarter of a second ----

const decodeFrames = 5

var noise = []rune("01▒░:;/<>#%&")

// decodeText shows the first part of s and noise for the rest, until age reaches decodeFrames.
func decodeText(s string, age, frame int) string {
	if age >= decodeFrames {
		return s
	}
	r := []rune(s)
	show := len(r) * age / decodeFrames
	var b strings.Builder
	b.WriteString(string(r[:show]))
	for i := show; i < len(r); i++ {
		if r[i] == ' ' {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(noise[(i*7+frame*3)%len(noise)])
	}
	return b.String()
}

// ---- radar ----

const (
	radarW = 31
	radarH = 13
)

type blip struct {
	h    uint32
	born int
}

func hashOf(s string) uint32 {
	f := fnv.New32a()
	f.Write([]byte(s))
	return f.Sum32()
}

type radarCell struct {
	r rune
	c lipgloss.Color
}

// radarGrid places the sweep, the rings and one dot per discovery. The sweep angle comes from the
// frame; without motion it rests at zero. A dot is bright when new, and flashes when the sweep passes.
func radarGrid(frame int, blips []blip, motion bool) [radarH][radarW]radarCell {
	var g [radarH][radarW]radarCell
	cx, cy := float64(radarW-1)/2, float64(radarH-1)/2
	theta := 0.0
	if motion {
		theta = math.Mod(float64(frame)*0.16, 2*math.Pi)
	}
	trailOf := func(phi float64) float64 {
		d := math.Mod(theta-phi, 2*math.Pi)
		if d < 0 {
			d += 2 * math.Pi
		}
		return d
	}
	for y := 0; y < radarH; y++ {
		for x := 0; x < radarW; x++ {
			dx, dy := (float64(x)-cx)/cx, (float64(y)-cy)/cy
			r := math.Hypot(dx, dy)
			cell := radarCell{' ', cLine}
			switch {
			case r > 1.02:
			case r > 0.9, r > 0.44 && r < 0.52:
				cell = radarCell{'·', cLine}
			case x == int(cx) && y == int(cy):
				cell = radarCell{'+', cFaint}
			case x == int(cx), y == int(cy):
				cell = radarCell{'·', cLine}
			}
			if r <= 1.02 && !(x == int(cx) && y == int(cy)) {
				if t := trailOf(math.Atan2(dy, dx)); motion && t < 1.1 {
					switch k := 1 - t/1.1; {
					case k > 0.8:
						cell = radarCell{'▓', cAccent}
					case k > 0.5:
						cell = radarCell{'▒', cAccent}
					case k > 0.2:
						cell = radarCell{'░', cFaint}
					}
				}
			}
			g[y][x] = cell
		}
	}
	for _, b := range blips {
		phi := float64(b.h%3600) / 3600 * 2 * math.Pi
		rad := 0.28 + float64((b.h>>12)%700)/1000
		x, y := int(math.Round(cx+rad*math.Cos(phi)*cx)), int(math.Round(cy+rad*math.Sin(phi)*cy))
		if x < 0 || x >= radarW || y < 0 || y >= radarH {
			continue
		}
		age := frame - b.born
		cell := radarCell{'•', cMuted}
		switch {
		case age < 8:
			cell = radarCell{'◉', cHot}
		case age < 40:
			cell = radarCell{'●', cAccent}
		}
		if motion && trailOf(phi) < 0.3 {
			cell = radarCell{'●', cHot}
		}
		g[y][x] = cell
	}
	return g
}

func (m tuiModel) radar() string {
	g := radarGrid(m.frame, m.blips, m.motion)
	var b strings.Builder
	for y := range g {
		for x := range g[y] {
			b.WriteString(lipgloss.NewStyle().Foreground(g[y][x].c).Render(string(g[y][x].r)))
		}
		if y < radarH-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// ---- progress bar with a moving glint ----

// glintBar is progressBar plus a bright cell travelling over the filled part while the stage is active.
func glintBar(done, total, width, frame int, active bool) string {
	n := 0
	if total > 0 {
		n = min(width, done*width/total)
	}
	var b strings.Builder
	pos := -1
	if active && n > 0 {
		pos = frame % (n + 8)
	}
	for i := 0; i < n; i++ {
		c := cAccent
		if i == pos || i == pos-1 {
			c = cHot
		}
		b.WriteString(lipgloss.NewStyle().Foreground(c).Render("━"))
	}
	return b.String() + lipgloss.NewStyle().Foreground(cLine).Render(strings.Repeat("─", width-n))
}

// ---- cascade when results appear ----

const cascadeFrames = 8

// cascadeRows is how many table rows are visible this frame (all of them when settled).
func (m tuiModel) cascadeRows(size int) int {
	if !m.motion || m.state != stDone {
		return size
	}
	return min(size, (m.frame-m.doneAt+1)*2)
}

// logText draws a log message, decoding it from noise while it is new.
func (m tuiModel) logText(l feedLine) string {
	msg := truncate(l.text, m.width()-27)
	if !m.motion || l.born == 0 || m.frame-(l.born-1) >= decodeFrames {
		return text.Render(msg)
	}
	return lipgloss.NewStyle().Foreground(cAccent).Render(decodeText(msg, m.frame-(l.born-1), m.frame))
}

const radarLeft = 68

// radarFits is true on terminals wide enough for the stage list and the radar side by side.
func (m tuiModel) radarFits() bool { return m.w >= radarLeft+radarW+6 }

// withRadar puts the radar to the right of the stage list when the terminal is wide enough.
func (m tuiModel) withRadar(stages string) string {
	if !m.radarFits() {
		return stages
	}
	const left = radarLeft
	caption := faint.Render(i18n.T(" radar · ") + strconv.Itoa(len(m.blips)) + i18n.T(" nombres"))
	panel := lipgloss.JoinVertical(lipgloss.Left, m.radar(), caption)
	return lipgloss.JoinHorizontal(lipgloss.Top, lipgloss.NewStyle().Width(left).Render(stages), panel) + "\n"
}

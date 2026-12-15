// Package style colors terminal text by severity.
// Piped output and NO_COLOR stay plain.
package style

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
)

const (
	reset  = "\x1b[0m"
	dim    = "\x1b[2m"
	bold   = "\x1b[1m"
	red    = "\x1b[1;91m"
	green  = "\x1b[92m"
	yellow = "\x1b[93m"
	cyan   = "\x1b[96m"
)

// Painter writes ANSI colors when enabled.
type Painter struct {
	on bool
}

// For enables color when w is a terminal and NO_COLOR is unset.
func For(w io.Writer) Painter {
	_, noColor := os.LookupEnv("NO_COLOR")
	return Painter{on: allow(noColor || os.Getenv("TERM") == "dumb", isTerminal(w))}
}

// On always colors. Tests use it to check severity colors without a terminal.
func On() Painter {
	return Painter{on: true}
}

func allow(disabled, tty bool) bool {
	if disabled || !tty {
		return false
	}
	return true
}

// Terminal reports whether w is a character device.
func Terminal(w io.Writer) bool {
	return isTerminal(w)
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// Rewriter keeps status on one line.
// A terminal is updated in place. A pipe receives the line only from Finish.
type Rewriter struct {
	w    io.Writer
	file *os.File
	tty  bool
	rows int
	mu   sync.Mutex
}

// NewRewriter binds status updates to w.
func NewRewriter(w io.Writer) *Rewriter {
	if w == nil {
		w = io.Discard
	}
	f, _ := w.(*os.File)
	return &Rewriter{w: w, file: f, tty: isTerminal(w)}
}

// Terminal reports whether updates rewrite the current line.
func (r *Rewriter) Terminal() bool {
	if r == nil {
		return false
	}
	return r.tty
}

// Update redraws the status line on a terminal. A pipe is left unchanged.
func (r *Rewriter) Update(line string) {
	if r == nil || !r.tty {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = r.paint(line, false)
}

// Finish writes the final line. A terminal overwrites the status in place
// and then moves to the next line. A pipe receives this line once.
func (r *Rewriter) Finish(line string) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.tty {
		_, err := fmt.Fprintln(r.w, sanitize(line))
		return err
	}
	return r.paint(line, true)
}

func (r *Rewriter) paint(line string, final bool) error {
	line = sanitize(line)
	width := 0
	if r.file != nil {
		width = termCols(r.file)
	}
	var out strings.Builder
	if r.rows > 1 {
		fmt.Fprintf(&out, "\x1b[%dA", r.rows-1)
	}
	out.WriteString("\r\x1b[J")
	out.WriteString(line)
	if final {
		out.WriteByte('\n')
	}
	if _, err := io.WriteString(r.w, out.String()); err != nil {
		return err
	}
	if final {
		r.rows = 0
	} else {
		r.rows = cursorRows(line, width)
	}
	return nil
}

func sanitize(line string) string {
	line = strings.ReplaceAll(line, "\n", " ")
	return strings.ReplaceAll(line, "\r", " ")
}

func visibleLen(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] != 0x1b {
			n++
			continue
		}
		if i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
				i++
			}
		}
	}
	return n
}

func cursorRows(s string, width int) int {
	n := visibleLen(s)
	if n == 0 || width <= 1 {
		return 1
	}
	rows := (n + width - 1) / width
	if n%width == 0 {
		rows++
	}
	if rows < 1 {
		return 1
	}
	return rows
}

// Dim is for labels and secondary text.
func (p Painter) Dim(s string) string { return p.wrap(dim, s) }

// Bold is for the product name.
func (p Painter) Bold(s string) string { return p.wrap(bold, s) }

// Info is for scan progress and volume counts.
func (p Painter) Info(s string) string { return p.wrap(cyan, s) }

// Warn is for an interesting stack that is not a confirmed finding.
func (p Painter) Warn(s string) string { return p.wrap(yellow, s) }

// OK is for a severity count that is zero.
func (p Painter) OK(s string) string { return p.wrap(green, s) }

// Critical is for a confirmed finding.
func (p Painter) Critical(s string) string { return p.wrap(red, s) }

// Hot paints n with hot when it is above zero, and green when it is zero.
func (p Painter) Hot(n int64, hot func(string) string) string {
	s := strconv.FormatInt(n, 10)
	if n > 0 {
		return hot(s)
	}
	return p.OK(s)
}

// Mark paints n with hot when it is above zero, and dim when it is zero.
func (p Painter) Mark(n int64, hot func(string) string) string {
	s := strconv.FormatInt(n, 10)
	if n > 0 {
		return hot(s)
	}
	return p.Dim(s)
}

func (p Painter) wrap(code, s string) string {
	if !p.on || s == "" {
		return s
	}
	return code + s + reset
}

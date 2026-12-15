package style

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestColorFollowsSeverity(t *testing.T) {
	p := On()
	if !strings.Contains(p.Critical("2"), "\x1b[1;91m2\x1b[0m") {
		t.Fatalf("critical: %q", p.Critical("2"))
	}
	if !strings.Contains(p.Hot(0, p.Critical), "\x1b[92m0\x1b[0m") {
		t.Fatalf("clear confirmed count: %q", p.Hot(0, p.Critical))
	}
	if !strings.Contains(p.Hot(3, p.Warn), "\x1b[93m3\x1b[0m") {
		t.Fatalf("warning count: %q", p.Hot(3, p.Warn))
	}
	if !strings.Contains(p.Info("80"), "\x1b[96m80\x1b[0m") {
		t.Fatalf("info: %q", p.Info("80"))
	}
}

func TestPlainWhenNotATerminal(t *testing.T) {
	var buf bytes.Buffer
	p := For(&buf)
	if p.Critical("1") != "1" || p.Warn("2") != "2" || p.OK("0") != "0" {
		t.Fatalf("piped writer was colored: %#v", p)
	}
}

func TestPipeKeepsASingleFinalLine(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRewriter(&buf)
	rw.Update("hidden")
	if buf.Len() != 0 {
		t.Fatalf("pipe received a progress tick: %q", buf.String())
	}
	rw.Finish("nemesscan  connect 1/1")
	if buf.String() != "nemesscan  connect 1/1\n" {
		t.Fatalf("final line: %q", buf.String())
	}
	if strings.Contains(buf.String(), "\x1b") {
		t.Fatalf("pipe was colored: %q", buf.String())
	}
}

func TestCursorRowsIgnoreColor(t *testing.T) {
	plain := "nemesscan"
	colored := "\x1b[1mnemesscan\x1b[0m"
	if visibleLen(colored) != len(plain) {
		t.Fatalf("visible %d", visibleLen(colored))
	}
	if cursorRows(plain, 5) != 2 {
		t.Fatalf("rows %d", cursorRows(plain, 5))
	}
	// A line that fills the width leaves the cursor on the next row.
	if cursorRows("0123456789", 5) != 3 {
		t.Fatalf("full rows %d", cursorRows("0123456789", 5))
	}
	if cursorRows(colored, 5) != cursorRows(plain, 5) {
		t.Fatal("color changed the row count")
	}
}

func TestAllow(t *testing.T) {
	if allow(true, true) {
		t.Fatal("NO_COLOR should disable color")
	}
	if allow(false, false) {
		t.Fatal("a pipe should stay plain")
	}
	if !allow(false, true) {
		t.Fatal("a terminal should use color")
	}
}

func TestFinishReportsWriteError(t *testing.T) {
	reader, writer := io.Pipe()
	reader.Close()
	defer writer.Close()
	for _, tty := range []bool{false, true} {
		rw := &Rewriter{w: writer, tty: tty}
		if err := rw.Finish("summary"); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("tty=%v: %v", tty, err)
		}
	}
}

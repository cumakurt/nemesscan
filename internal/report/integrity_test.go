package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nemesscan/internal/scan"
)

func TestPrivateReportPublication(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "success"
		if fail {
			name = "write error"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "report.txt")
			published, err := writePrivateReport(path, func(w io.Writer) error {
				if _, err := io.WriteString(w, "first"); err != nil {
					return err
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("unfinished report visible: %v", err)
				}
				if fail {
					return io.ErrShortWrite
				}
				_, err := io.WriteString(w, " second")
				return err
			})
			files, readErr := os.ReadDir(dir)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if fail {
				if !errors.Is(err, io.ErrShortWrite) || published != "" || len(files) != 0 {
					t.Fatalf("failed write: path=%q files=%v err=%v", published, files, err)
				}
				return
			}
			if err != nil || published != path || len(files) != 1 {
				t.Fatalf("publication: path=%q files=%v err=%v", published, files, err)
			}
			body, err := os.ReadFile(path)
			if err != nil || string(body) != "first second" {
				t.Fatalf("content: %q err=%v", body, err)
			}
		})
	}
}

func TestJSONCancellationIndependentOfFullResults(t *testing.T) {
	for _, full := range []bool{true, false} {
		for _, cancelled := range []bool{true, false} {
			var raw bytes.Buffer
			opt := JSONOptions{Cancelled: cancelled, AffectedFile: "finished.txt", DetectedFile: "list.txt"}
			if err := WriteJSON(&raw, scan.Summary{FullResults: full}, opt); err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Cancelled *bool  `json:"cancelled"`
				Full      *bool  `json:"full_results"`
				Affected  string `json:"affected_file"`
				Detected  string `json:"detected_file"`
			}
			if err := json.Unmarshal(raw.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Cancelled == nil || *doc.Cancelled != cancelled || doc.Full == nil || *doc.Full != full {
				t.Fatalf("cancelled=%v full=%v: %s", cancelled, full, raw.String())
			}
			if doc.Detected != "list.txt" || (doc.Affected == "") != cancelled {
				t.Fatalf("unexpected report paths: %s", raw.String())
			}
		}
	}
}

func TestCancelledStatusOmitsAccount(t *testing.T) {
	summary := scan.Summary{Poc: true, Results: []scan.EndpointResult{{
		Affected: true, PocStatus: "verified", PocOutput: "private-account",
	}}}
	for _, path := range []string{"", "list.txt"} {
		line := CancelLine(io.Discard, summary, path)
		if strings.Contains(line, "private-account") || !strings.Contains(line, "cancelled") {
			t.Fatalf("unexpected cancellation line: %s", line)
		}
	}
}

type failingWriter struct{ remaining int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.remaining == 0 {
		return 0, io.ErrClosedPipe
	}
	w.remaining--
	return len(p), nil
}

func TestReportWriteErrors(t *testing.T) {
	if err := WriteText(&failingWriter{}, scan.Summary{}, ""); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("text: %v", err)
	}
	if err := WriteJSON(&failingWriter{}, scan.Summary{}, JSONOptions{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("JSON: %v", err)
	}
	for _, status := range []string{"executed", "failed"} {
		summary := scan.Summary{PocCommand: "example", Results: []scan.EndpointResult{{
			PocStatus: status, PocOutput: "out", PocStderr: "error",
		}}}
		writes := 4
		if status == "failed" {
			writes = 2
		}
		for i := 0; i < writes; i++ {
			err := WriteCommandOutput(&failingWriter{remaining: i}, summary)
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("%s, write %d: %v", status, i+1, err)
			}
		}
	}
}

func TestMissingReportPathDoesNotExposeLongAccountList(t *testing.T) {
	summary := scan.Summary{Poc: true}
	for i := 0; i <= screenListLimit; i++ {
		summary.Results = append(summary.Results, scan.EndpointResult{
			Affected: true, PocStatus: "verified", PocOutput: "private-account",
		})
	}
	if strings.Contains(FinishLine(io.Discard, summary, ""), "private-account") {
		t.Fatal("the unavailable file caused account names to appear in the status line")
	}
}

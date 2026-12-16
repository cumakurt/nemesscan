package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"nemesscan/internal/cli"
	"nemesscan/internal/report"
	"nemesscan/internal/scan"
	"nemesscan/internal/style"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cfg, err := cli.Parse(args, os.Stderr)
	if err != nil {
		switch {
		case errors.Is(err, flag.ErrHelp):
			return 0
		case errors.Is(err, cli.ErrUsage):
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		default:
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	signature := scan.Signature(cfg.Options)
	statePath := scan.StatePath(".", signature)
	if cfg.Fresh {
		if err := scan.RemoveProgress(statePath); err != nil {
			fmt.Fprintln(os.Stderr, "warning:", err)
		}
	} else if saved, err := scan.LoadProgress(statePath); err != nil {
		fmt.Fprintln(os.Stderr, "warning: saved progress ignored:", err)
	} else if saved != nil && saved.Signature == signature {
		cfg.Options.Resume = saved
		fmt.Fprintf(os.Stderr, "resuming: %d/%d jobs already done\n", saved.DoneCount(), saved.Jobs)
	}
	cfg.Options.StateFile = statePath

	live := style.NewRewriter(os.Stderr)
	cfg.Options.Status = os.Stderr
	cfg.Options.Live = live
	summary, err := scan.Run(ctx, cfg.Options)
	if err == nil {
		if removeErr := scan.RemoveProgress(statePath); removeErr != nil {
			fmt.Fprintln(os.Stderr, "warning:", removeErr)
		}
	}
	if summary.StateError != nil {
		fmt.Fprintln(os.Stderr, "warning: could not save progress:", summary.StateError)
	}
	cancelled := errors.Is(err, context.Canceled)
	var detectedFile, affectedFile string
	var fileErr error
	if cancelled {
		// Keep every exposure candidate found before the stop.
		// More than 10 go to a file; the rest stay on the status line.
		detectedFile, fileErr = report.WriteDetectedFile(".", summary)
	} else {
		detectedFile, fileErr = report.WriteDetectionReport(".", summary)
		if fileErr == nil {
			affectedFile, fileErr = report.WriteAffectedFile(".", summary)
		}
	}
	// A terminal keeps information and progress on one line. A pipe still
	// receives that line on stdout. JSON stays on stdout either way.
	interactive := live.Terminal() && style.Terminal(os.Stdout)
	line := func(w *os.File) string {
		if cancelled {
			return report.CancelLine(w, summary, detectedFile)
		}
		return report.FinishLine(w, summary, affectedFile)
	}
	writeStatus := func(w *os.File, terminal bool) error {
		var err error
		if terminal {
			err = live.Finish(line(w))
		} else {
			_, err = fmt.Fprintln(w, line(w))
		}
		if err == nil && detectedFile != "" {
			_, err = fmt.Fprintln(w, report.DetectionFileLine(w, detectedFile))
		}
		return err
	}
	var statusErr, writeErr error
	if live.Terminal() {
		statusErr = writeStatus(os.Stderr, true)
	}
	switch {
	case cfg.JSON:
		writeErr = report.WriteJSON(os.Stdout, summary, report.JSONOptions{
			Cancelled:    cancelled,
			AffectedFile: affectedFile,
			DetectedFile: detectedFile,
		})
	case cfg.JSONL:
		writeErr = report.WriteJSONL(os.Stdout, summary)
	default:
		if !interactive {
			writeErr = writeStatus(os.Stdout, false)
		}
		if summary.PocCommand != "" && !cancelled && writeErr == nil {
			// The command output is the deliverable, so it is printed after
			// the status line, on a terminal too.
			writeErr = report.WriteCommandOutput(os.Stdout, summary)
		}
	}
	return finish(os.Stderr, err, errors.Join(fileErr, statusErr, writeErr))
}

// An output error takes precedence even when cancellation was requested.
func finish(stderr io.Writer, runErr, outputErr error) int {
	if outputErr != nil {
		fmt.Fprintln(stderr, "error:", outputErr)
		return 1
	}
	if errors.Is(runErr, context.Canceled) {
		return 130
	}
	if runErr != nil {
		fmt.Fprintln(stderr, "error:", runErr)
		return 1
	}
	return 0
}

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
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

	live := style.NewRewriter(os.Stderr)
	cfg.Options.Status = os.Stderr
	cfg.Options.Live = live
	summary, err := scan.Run(ctx, cfg.Options)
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
	writeLines := func(w *os.File) {
		fmt.Fprintln(w, line(w))
		if detectedFile != "" {
			fmt.Fprintln(w, report.DetectionFileLine(w, detectedFile))
		}
	}
	if live.Terminal() {
		live.Finish(line(os.Stderr))
		if detectedFile != "" {
			fmt.Fprintln(os.Stderr, report.DetectionFileLine(os.Stderr, detectedFile))
		}
	}
	var writeErr error
	if cfg.JSON {
		jsonDetected := detectedFile
		jsonAffected := affectedFile
		if cancelled {
			jsonAffected = ""
		}
		writeErr = report.WriteJSON(os.Stdout, summary, jsonAffected, jsonDetected)
	} else {
		if !interactive {
			writeLines(os.Stdout)
		}
		if summary.PocCommand != "" && !cancelled && writeErr == nil {
			// The command output is the deliverable, so it is printed after
			// the status line, on a terminal too.
			writeErr = report.WriteCommandOutput(os.Stdout, summary)
		}
	}
	if writeErr != nil {
		fmt.Fprintln(os.Stderr, "error:", writeErr)
		return 1
	}
	if fileErr != nil {
		fmt.Fprintln(os.Stderr, "error:", fileErr)
		return 1
	}
	if err != nil {
		if cancelled {
			return 130
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

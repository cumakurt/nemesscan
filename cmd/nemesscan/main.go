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
	var listFile string
	var fileErr error
	if cancelled {
		// Keep every exposure candidate found before the stop.
		// More than 10 go to a file; the rest stay on the status line.
		listFile, fileErr = report.WriteDetectedFile(".", summary)
	} else {
		listFile, fileErr = report.WriteAffectedFile(".", summary)
	}
	// A terminal keeps information and progress on one line. A pipe still
	// receives that line on stdout. JSON stays on stdout either way.
	interactive := live.Terminal() && style.Terminal(os.Stdout)
	lineFor := report.StatusLine
	if cancelled {
		lineFor = report.CancelLine
	}
	if live.Terminal() {
		live.Finish(lineFor(os.Stderr, summary, listFile))
	}
	var writeErr error
	if cfg.JSON {
		detectedFile := ""
		affectedFile := listFile
		if cancelled {
			detectedFile = listFile
			affectedFile = ""
		}
		writeErr = report.WriteJSON(os.Stdout, summary, affectedFile, detectedFile)
	} else if !interactive {
		fmt.Fprintln(os.Stdout, lineFor(os.Stdout, summary, listFile))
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

package cli

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse([]string{"--target", "192.0.2.10", "192.0.2.11"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Options.Hosts) != 2 {
		t.Fatalf("hosts: %v", cfg.Options.Hosts)
	}
	if ports := joinPorts(cfg.Options.Ports); ports != "80,443,8080" {
		t.Fatalf("ports: %s", ports)
	}
	if cfg.JSON || cfg.OpenOnly {
		t.Fatal("expected text output of every port")
	}
	if cfg.Options.AssumeConfirmed {
		t.Fatal("exposure candidates must not be confirmed by default")
	}
}

func TestParseAssumeConfirmed(t *testing.T) {
	cfg, err := Parse([]string{"--target", "192.0.2.10", "--assume-confirmed"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Options.AssumeConfirmed {
		t.Fatal("--assume-confirmed was not applied")
	}
}

func TestParseFileAndCustomPorts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(path, []byte("# skip\n192.0.2.0/30\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse([]string{
		"--file", path,
		"--port", "8080-8081",
		"--port", "443",
		"--concurrency", "8",
		"--timeout", "1s",
		"--connect-timeout", "200ms",
		"--json",
		"--open-only",
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Options.Hosts) != 0 || len(cfg.Options.Spans) != 1 || cfg.Options.Spans[0].Count != 4 || cfg.Options.Spans[0].First.String() != "192.0.2.0" {
		t.Fatalf("hosts %d spans %+v", len(cfg.Options.Hosts), cfg.Options.Spans)
	}
	if joinPorts(cfg.Options.Ports) != "443,8080,8081" {
		t.Fatalf("ports: %v", cfg.Options.Ports)
	}
	if !cfg.JSON || !cfg.OpenOnly || cfg.Options.Concurrency != 8 {
		t.Fatalf("flags were not applied: %+v", cfg)
	}
}

func TestParseWholeIPv4Space(t *testing.T) {
	_, err := Parse([]string{"--target", "0.0.0.0/0"}, io.Discard)
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("whole IPv4 space: %v", err)
	}
}

func TestParseRejectsBadInput(t *testing.T) {
	_, err := Parse(nil, io.Discard)
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("missing targets: %v", err)
	}
	_, err = Parse([]string{"--target", "not-an-ip"}, io.Discard)
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("hostname: %v", err)
	}
	_, err = Parse([]string{"--target", "192.0.2.10", "--port", "1-400"}, io.Discard)
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("port cap: %v", err)
	}
	_, err = Parse([]string{"--help"}, io.Discard)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("help: %v", err)
	}
}

func joinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

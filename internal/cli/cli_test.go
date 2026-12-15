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
	_, err = Parse([]string{"--target", "bad host"}, io.Discard)
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("invalid target: %v", err)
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

func TestPocFlag(t *testing.T) {
	base := []string{"--target", "192.0.2.10"}
	if cfg, err := Parse(base, io.Discard); err != nil || cfg.Options.Poc {
		t.Fatalf("poc must be off by default: %+v %v", cfg.Options, err)
	}
	cfg, err := Parse(append(base, "--poc", "enable"), io.Discard)
	if err != nil || !cfg.Options.Poc {
		t.Fatalf("explicit opt-in: %+v %v", cfg.Options, err)
	}
	for _, value := range []string{"true", "1", "disable", "yes", "enabled", "ENABLE", " enable ", " enabled "} {
		if _, err := Parse(append(base, "--poc", value), io.Discard); !errors.Is(err, ErrUsage) {
			t.Fatalf("%q should be a usage error, got %v", value, err)
		}
	}
}

func TestCommandRequiresPoc(t *testing.T) {
	base := []string{"--target", "192.0.2.10"}
	if _, err := Parse(append(base, "--cmd", "whoami"), io.Discard); !errors.Is(err, ErrUsage) {
		t.Fatalf("--cmd alone: %v", err)
	}
	cfg, err := Parse(append(base, "--poc", "enable", "--cmd", "whoami /all"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Options.Poc || cfg.Options.PocCommand != "whoami /all" {
		t.Fatalf("cmd: %+v", cfg.Options)
	}
}

func TestPocTuningFlags(t *testing.T) {
	cfg, err := Parse([]string{
		"--target", "192.0.2.10",
		"--poc", "enable",
		"--dots", "12",
		"--max-segment", "1024",
		"--read-retries", "5",
		"--base-path", "/owa/auth",
		"--winsxs", "x86_netfx4-dir-a",
		"--winsxs", "amd64_netfx4-dir-b",
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Options.PocConfig
	if got.Dots != 12 || got.MaxSegment != 1024 || got.ReadRetries != 5 || got.BasePath != "/owa/auth" {
		t.Fatalf("config: %+v", got)
	}
	if len(got.Candidates) != 2 || got.Candidates[0] != "x86_netfx4-dir-a" {
		t.Fatalf("candidates: %v", got.Candidates)
	}
}

func TestPocConfigDefaultsToEmbeddedList(t *testing.T) {
	cfg, err := Parse([]string{"--target", "192.0.2.10", "--poc", "enable"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Options.PocConfig.Candidates) != 0 {
		t.Fatalf("the embedded list must stay implicit, got %d entries", len(cfg.Options.PocConfig.Candidates))
	}
	if cfg.Options.PocConfig.Dots != 8 || cfg.Options.PocConfig.MaxSegment != 260 || cfg.Options.PocConfig.BasePath != "/" {
		t.Fatalf("defaults: %+v", cfg.Options.PocConfig)
	}
}

func TestPocConfigFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "winsxs.txt")
	if err := os.WriteFile(path, []byte("# note\nx86_netfx4-a  # live\namd64_netfx4-b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse([]string{"--target", "192.0.2.10", "--poc", "enable", "--winsxs-file", path}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Options.PocConfig.Candidates; len(got) != 2 || got[0] != "x86_netfx4-a" || got[1] != "amd64_netfx4-b" {
		t.Fatalf("candidates: %v", got)
	}

	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("# nothing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]string{"--target", "192.0.2.10", "--poc", "enable", "--winsxs-file", empty}, io.Discard); !errors.Is(err, ErrUsage) {
		t.Fatalf("empty file: %v", err)
	}
	if _, err := Parse([]string{"--target", "192.0.2.10", "--poc", "enable", "--winsxs-file", filepath.Join(dir, "missing")}, io.Discard); !errors.Is(err, ErrUsage) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestPocTuningBounds(t *testing.T) {
	base := []string{"--target", "192.0.2.10", "--poc", "enable"}
	for _, bad := range [][]string{
		{"--dots", "0"},
		{"--dots", "65"},
		{"--max-segment", "10"},
		{"--read-retries", "0"},
		{"--read-retries", "11"},
	} {
		if _, err := Parse(append(base, bad...), io.Discard); !errors.Is(err, ErrUsage) {
			t.Fatalf("%v should be a usage error, got %v", bad, err)
		}
	}
}

func TestFreshFlag(t *testing.T) {
	cfg, err := Parse([]string{"--target", "192.0.2.10"}, io.Discard)
	if err != nil || cfg.Fresh {
		t.Fatalf("fresh must be off by default: %+v %v", cfg, err)
	}
	cfg, err = Parse([]string{"--target", "192.0.2.10", "--fresh"}, io.Discard)
	if err != nil || !cfg.Fresh {
		t.Fatalf("--fresh was not applied: %+v %v", cfg, err)
	}
}

func TestParseURLAndHostnameTargets(t *testing.T) {
	// localhost resolves deterministically without the network.
	cfg, err := Parse([]string{"--target", "http://localhost"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Options.Hosts) == 0 {
		t.Fatal("localhost resolved to no addresses")
	}
	for _, ip := range cfg.Options.Hosts {
		hs, ok := cfg.Options.HostSettings[ip]
		if !ok || hs.Name != "localhost" || joinPorts(hs.Ports) != "80" {
			t.Fatalf("http URL settings for %s: %+v", ip, hs)
		}
	}

	cfg, err = Parse([]string{"--target", "https://localhost"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range cfg.Options.Hosts {
		hs, ok := cfg.Options.HostSettings[ip]
		if !ok || hs.Name != "localhost" || joinPorts(hs.Ports) != "443" {
			t.Fatalf("https URL settings for %s: %+v", ip, hs)
		}
	}

	cfg, err = Parse([]string{"--target", "https://localhost:8443/web"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range cfg.Options.Hosts {
		hs := cfg.Options.HostSettings[ip]
		if joinPorts(hs.Ports) != "8443" || hs.Name != "localhost" {
			t.Fatalf("explicit URL port: %+v", hs)
		}
	}

	cfg, err = Parse([]string{"--target", "localhost"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range cfg.Options.Hosts {
		hs, ok := cfg.Options.HostSettings[ip]
		if !ok || hs.Name != "localhost" || joinPorts(hs.Ports) != "80,443,8080" {
			t.Fatalf("plain hostname settings for %s: %+v", ip, hs)
		}
	}
}

func TestParseRejectsBadURLTargets(t *testing.T) {
	for _, target := range []string{
		"ftp://example.com",
		"http://",
		"http://user:pass@example.com",
		"http://example.com:99999",
		"example.com:abc",
	} {
		if _, err := Parse([]string{"--target", target}, io.Discard); !errors.Is(err, ErrUsage) {
			t.Fatalf("%q should be a usage error, got %v", target, err)
		}
	}
}

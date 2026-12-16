// Package cli parses the nemesscan command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"nemesscan/internal/poc"
	"nemesscan/internal/scan"
	"nemesscan/internal/targets"
)

// ErrUsage marks a bad command line. Process exit status should be 2.
var ErrUsage = errors.New("usage")

type usageError struct {
	msg string
}

func (e *usageError) Error() string { return e.msg }

func (e *usageError) Unwrap() error { return ErrUsage }

// Config is a parsed invocation.
type Config struct {
	Options  scan.Options
	JSON     bool
	JSONL    bool
	OpenOnly bool
	// Fresh discards saved progress for this scan instead of resuming it.
	Fresh bool
}

// Parse reads args as they appear after the program name.
// stderr receives the usage text. It must be non-nil.
func Parse(args []string, stderr io.Writer) (Config, error) {
	if stderr == nil {
		return Config{}, fmt.Errorf("stderr is nil")
	}

	fs := flag.NewFlagSet("nemesscan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `nemesscan detects exposed Microsoft IIS and ASP.NET Framework hosts.

The scanner connects to TCP ports, then sends GET / when a port is open.
IIS together with ASP.NET Framework is an exposure candidate for
CVE-2026-142748. Any identified IIS service is an exposure candidate for
CVE-2026-105519. Neither finding is confirmed. No exploit request is sent
unless --poc enable is passed. Response headers do not show whether the
2026-12-08 .NET Framework update or the 2026-12-10 Windows update is
installed.

Developer: Cuma KURT <cumakurt@gmail.com>
https://github.com/cumakurt/nemesscan
https://www.linkedin.com/in/cuma-kurt-34414917/
Copyright (C) 2026 Cuma KURT
License: GNU Affero General Public License v3.0 or later. See the LICENSE file.

Usage:
  nemesscan --target 192.0.2.10
  nemesscan --target 192.0.2.0/24
  nemesscan --target www.example.com
  nemesscan --target https://www.example.com
  nemesscan --file targets.txt --port 80,443,8080
  nemesscan --target 192.0.2.10 --port 8080-8082 --json
  nemesscan --target 192.0.2.10 --poc enable
  nemesscan --target 192.0.2.10 --poc enable --cmd "whoami /all"

Targets are IP addresses, CIDR prefixes, hostnames, or http(s) URLs. A file
has one target per line. Blank lines and lines starting with # are ignored.
Hostnames are resolved to their addresses. A plain hostname scans the default
ports like an IP; an http:// or https:// URL scans only its own port (80 or
443, or the explicit port in the URL) and sends the hostname in the Host
header. Every address in a prefix is scanned. IPv4 prefixes are walked
without storing every address. 0.0.0.0/0 is rejected because it is the
entire IPv4 address space.

The default ports are 80, 443, and 8080. --port replaces that list.
Connect and fingerprint run at the same time. --concurrency is the worker
count for each of those pools (default 256). Counts and progress stay on
one line while the scan runs. Exposure candidates are written, with IP
details, to nemesscan-detected-YYYYMMDD-HHMMSS-<pid>.txt and the next line
shows that path. Those rows are not confirmed findings, unless
--assume-confirmed marks them as assumed. The line lists confirmed
hosts. With --poc enable, verified hosts are listed as affected, and when
more than 10 were verified that list is written to nemesscan-affected-*.txt
and the line shows the file path.
Ctrl+C stops the scan and keeps exposure candidates found so far.
Up to 10 stay on the line. More than 10 are written to
nemesscan-detected-*.txt and the path is printed on the next line.
Those rows are not confirmed findings unless --assume-confirmed is set.
--assume-confirmed counts every exposure candidate as confirmed for test or
lab runs. It is off by default and the line marks those hosts as assumed.
The headers still do not show whether the updates are installed, so the
result is an assumption, not proof.
Progress is saved while the scan runs in .nemesscan-state-<id>.json in the
current directory. If the scan is stopped or interrupted, running the same
command again continues where it left off instead of starting over. The file
is removed when the scan finishes; --fresh discards it and starts from zero.
Use --json for the full per-port records. A walked prefix keeps counts and
exposure candidates in that report, not every closed port.
Connections are direct. TLS certificate checks are disabled because targets
are raw IP addresses; by default only a public GET / is sent.

--poc enable runs CVE-specific checks automatically on detected exposure
candidates. For CVE-2026-142748 (IIS + ASP.NET Framework) it runs the request
chain: without --cmd it runs whoami and marks the host affected only when a
complete account name comes back, and --cmd replaces whoami with another
command and prints its stdout and stderr per host. For CVE-2026-105519 (any
IIS exposure candidate) it runs the protected-source disclosure probe against
web.config and marks the host affected only when the crafted request returns
disclosed ASP.NET configuration content. When both apply, 142748 is tried
first and 105519 is attempted automatically if 142748 does not confirm. The
CVE-2026-142748 landing page is an ASP.NET page in WinSxS whose directory name
depends on the .NET Framework build, so the embedded list covers .NET 2.0
through 4.8.1 on Windows 7 through 11 and ARM64; --winsxs or --winsxs-file
replaces it. A deep webroot needs more --dots, a raised UrlSegmentMaxLength
needs --max-segment, and a child application needs --base-path. Without --poc
enable the report has no affected value and no exploit/disclosure probe is
sent. This sends exploit/probe requests; use it only on systems you own or are
written-authorized to test.

Scan only systems for which you hold prior written authorization. The full
legal notice is in README.md: responsibility for the use, for every command
sent, and for any resulting damage rests entirely with the operator, not with
the author.

`)
		fs.PrintDefaults()
	}

	var targetSpecs []string
	addTarget := func(s string) error {
		targetSpecs = append(targetSpecs, s)
		return nil
	}
	fs.Func("target", "IP address or CIDR prefix (repeatable)", addTarget)
	fs.Func("t", "IP address or CIDR prefix (repeatable)", addTarget)

	file := fs.String("file", "", "File of IP addresses or CIDR prefixes, one per line")
	fileShort := fs.String("f", "", "Same as --file")

	var portSpecs []string
	fs.Func("port", "Ports or ranges, comma-separated (repeatable). Default 80,443,8080", func(s string) error {
		portSpecs = append(portSpecs, s)
		return nil
	})

	connectRaw := fs.String("connect-timeout", "2s", "TCP connect timeout (100ms to 30s)")
	httpRaw := fs.String("timeout", "5s", "HTTP request timeout, fingerprint and poc (100ms to 60s)")
	concurrency := fs.Int("concurrency", 256, "Workers for connect and for fingerprint (1-512 each)")
	asJSON := fs.Bool("json", false, "Write a JSON report to stdout")
	asJSONL := fs.Bool("jsonl", false, "Write one JSON object per result line to stdout")
	openOnly := fs.Bool("open-only", false, "Accepted for compatibility; the text report already omits per-port lines")
	assumeConfirmed := fs.Bool("assume-confirmed", false, "Count every exposure candidate as confirmed (test and lab runs only)")
	fresh := fs.Bool("fresh", false, "Ignore saved progress and start the scan from the beginning")
	pocMode := fs.String("poc", "", "PoC mode: enable|disable|all|none or comma list (142748,105519)")
	pocCommand := fs.String("cmd", "", "Command to run on each matching host (needs --poc enable); empty runs whoami")
	var winsxsSpecs []string
	fs.Func("winsxs", "WinSxS landing directory or page path (repeatable); replaces the embedded list", func(s string) error {
		winsxsSpecs = append(winsxsSpecs, s)
		return nil
	})
	winsxsFile := fs.String("winsxs-file", "", "Read landing candidates from this file instead of the embedded list")
	basePath := fs.String("base-path", "/", "Application virtual directory, for example /owa/auth")
	dots := fs.Int("dots", 8, `"..." traversal segments (raise it for a deep webroot)`)
	maxSegment := fs.Int("max-segment", 260, "http.sys UrlSegmentMaxLength (raise it if the target changed that registry value)")
	readRetries := fs.Int("read-retries", 3, "PoC read-back attempts per landing page (1-10)")
	var poc105519Files []string
	fs.Func("poc-105519-file", "Protected file to probe for CVE-2026-105519 (repeatable, default web.config)", func(s string) error {
		poc105519Files = append(poc105519Files, s)
		return nil
	})
	poc105519SHA256 := fs.String("poc-105519-sha256", "", "Expected SHA-256 of the protected file for strict CVE-2026-105519 confirmation")
	poc105519ViewStatePage := fs.String("poc-105519-viewstate-page", "", "Optional ASP.NET page path for safe legacy ViewState MAC preflight (no payload)")
	poc105519RCE := fs.Bool("poc-105519-rce", false, "Send signed ViewState payload after a passed preflight (requires --poc-105519-viewstate-page and --poc-105519-exe; execution must be verified by side effect)")
	poc105519Exe := fs.String("poc-105519-exe", "", "Executable for --poc-105519-rce (explicit authorized testing only)")
	poc105519Args := fs.String("poc-105519-args", "", "Arguments for --poc-105519-rce")
	auditLog := fs.String("audit-log", "", "Append JSONL audit records for PoC actions to this file")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Config{}, err
		}
		return Config{}, &usageError{msg: err.Error()}
	}

	targetSpecs = append(targetSpecs, fs.Args()...)
	path := strings.TrimSpace(*file)
	if path == "" {
		path = strings.TrimSpace(*fileShort)
	} else if strings.TrimSpace(*fileShort) != "" && strings.TrimSpace(*fileShort) != path {
		return Config{}, &usageError{msg: "--file and --f point at different files"}
	}
	if len(targetSpecs) == 0 && path == "" {
		fs.Usage()
		return Config{}, &usageError{msg: "no targets: pass --target or --file"}
	}

	set, err := targets.Load(targetSpecs, path)
	if err != nil {
		return Config{}, &usageError{msg: err.Error()}
	}

	portSpec := strings.Join(portSpecs, ",")
	if strings.TrimSpace(portSpec) == "" {
		portSpec = "80,443,8080"
	}
	ports, err := targets.ParsePorts(portSpec)
	if err != nil {
		return Config{}, &usageError{msg: err.Error()}
	}
	hosts, hostSettings, spans, err := resolveTargets(set, ports)
	if err != nil {
		return Config{}, err
	}

	pocOn, poc142748, poc105519, err := parsePoc(*pocMode)
	if err != nil {
		return Config{}, &usageError{msg: err.Error()}
	}
	command := strings.TrimSpace(*pocCommand)
	if command != "" && !poc142748 {
		return Config{}, &usageError{msg: "--cmd requires CVE-2026-142748 PoC to be enabled (--poc enable/142748/all)"}
	}
	if *dots < 1 || *dots > 64 {
		return Config{}, &usageError{msg: "dots must be between 1 and 64"}
	}
	if *maxSegment < 64 || *maxSegment > 4096 {
		return Config{}, &usageError{msg: "max-segment must be between 64 and 4096"}
	}
	if *readRetries < 1 || *readRetries > 10 {
		return Config{}, &usageError{msg: "read-retries must be between 1 and 10"}
	}
	pocConfig, err := buildPocConfig(winsxsSpecs, strings.TrimSpace(*winsxsFile), strings.TrimSpace(*basePath), *dots, *maxSegment, *readRetries)
	if err != nil {
		return Config{}, &usageError{msg: err.Error()}
	}
	if *poc105519RCE && !poc105519 {
		return Config{}, &usageError{msg: "--poc-105519-rce requires CVE-2026-105519 PoC to be enabled"}
	}
	if *poc105519RCE && strings.TrimSpace(*poc105519ViewStatePage) == "" {
		return Config{}, &usageError{msg: "--poc-105519-rce requires --poc-105519-viewstate-page"}
	}
	if *poc105519RCE && strings.TrimSpace(*poc105519Exe) == "" {
		return Config{}, &usageError{msg: "--poc-105519-rce requires --poc-105519-exe"}
	}
	if strings.TrimSpace(*poc105519SHA256) != "" && len(strings.TrimSpace(*poc105519SHA256)) != 64 {
		return Config{}, &usageError{msg: "--poc-105519-sha256 must be 64 hex characters"}
	}

	connectTimeout, err := parseDuration("connect-timeout", *connectRaw, 100*time.Millisecond, 30*time.Second)
	if err != nil {
		return Config{}, &usageError{msg: err.Error()}
	}
	httpTimeout, err := parseDuration("timeout", *httpRaw, 100*time.Millisecond, 60*time.Second)
	if err != nil {
		return Config{}, &usageError{msg: err.Error()}
	}
	if *concurrency < 1 || *concurrency > 512 {
		return Config{}, &usageError{msg: "concurrency must be between 1 and 512"}
	}

	return Config{
		JSON:     *asJSON,
		JSONL:    *asJSONL,
		OpenOnly: *openOnly,
		Fresh:    *fresh,
		Options: scan.Options{
			Hosts:           hosts,
			Spans:           spans,
			HostSettings:    hostSettings,
			Ports:           ports,
			ConnectTimeout:  connectTimeout,
			HTTPTimeout:     httpTimeout,
			Concurrency:     *concurrency,
			AssumeConfirmed: *assumeConfirmed,
			Poc:             pocOn,
			Poc142748:       poc142748,
			Poc105519:       poc105519,
			PocCommand:      command,
			PocConfig:       pocConfig,
			Poc105519Config: poc.Options105519{
				Files:          poc105519Files,
				ExpectedSHA256: strings.TrimSpace(*poc105519SHA256),
				ViewStatePage:  strings.TrimSpace(*poc105519ViewStatePage),
				RCE:            *poc105519RCE,
				Exe:            strings.TrimSpace(*poc105519Exe),
				Args:           *poc105519Args,
			},
			AuditLog: strings.TrimSpace(*auditLog),
		},
	}, nil
}

// resolveTimeout bounds hostname lookups during argument parsing.
const resolveTimeout = 15 * time.Second

// resolveTargets turns hostname targets into addresses and builds per-host
// port and name settings. An explicit URL or host:port keeps its own ports;
// plain IPs and hostnames use defaultPorts.
func resolveTargets(set targets.Set, defaultPorts []int) ([]netip.Addr, map[netip.Addr]scan.HostSetting, []targets.Span, error) {
	ctx := context.Background()
	if len(set.Names) > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, resolveTimeout)
		defer cancel()
	}
	resolved, err := set.Resolve(ctx, defaultPorts, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	hosts := make([]netip.Addr, 0, len(resolved.Hosts))
	settings := make(map[netip.Addr]scan.HostSetting)
	for _, h := range resolved.Hosts {
		hosts = append(hosts, h.Addr)
		if h.Name != "" || !slices.Equal(h.Ports, defaultPorts) {
			settings[h.Addr] = scan.HostSetting{Ports: h.Ports, Name: h.Name}
		}
	}
	return hosts, settings, resolved.Spans, nil
}

// buildPocConfig assembles the target assumptions. An explicit --winsxs or
// --winsxs-file replaces the embedded landing list; the embedded list already
// covers .NET Framework 2.0 through 4.8.1.
func buildPocConfig(explicit []string, file, basePath string, dots, maxSegment, readRetries int) (poc.Config, error) {
	cfg := poc.Config{
		BasePath:    basePath,
		Dots:        dots,
		MaxSegment:  maxSegment,
		ReadRetries: readRetries,
	}
	switch {
	case len(explicit) > 0:
		cfg.Candidates = poc.ParseCandidates(strings.Join(explicit, "\n"))
	case file != "":
		body, err := os.ReadFile(file)
		if err != nil {
			return poc.Config{}, fmt.Errorf("read winsxs file: %w", err)
		}
		cfg.Candidates = poc.ParseCandidates(string(body))
		if len(cfg.Candidates) == 0 {
			return poc.Config{}, fmt.Errorf("winsxs file %s has no candidates", file)
		}
	}
	return cfg, nil
}

// parsePoc accepts explicit PoC selectors. "enable" enables all built-in PoCs
// for backward compatibility. Ambiguous values remain errors.
func parsePoc(raw string) (enabled bool, cve142748 bool, cve105519 bool, err error) {
	if raw == "" {
		return false, false, false, nil
	}
	// Preserve strict legacy behavior for the old single "enable" value.
	if raw == "enable" {
		return true, true, true, nil
	}
	s := strings.TrimSpace(strings.ToLower(raw))
	switch s {
	case "all":
		return true, true, true, nil
	case "none":
		return false, false, false, nil
	}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		switch part {
		case "all":
			cve142748, cve105519 = true, true
		case "142748", "cve-2026-142748", "cve2026142748":
			cve142748 = true
		case "105519", "cve-2026-105519", "cve2026105519":
			cve105519 = true
		case "none":
			// explicit no-op selector
		default:
			return false, false, false, fmt.Errorf("unknown --poc value %q (use enable, all, none, 142748, 105519)", raw)
		}
	}
	enabled = cve142748 || cve105519
	if !enabled {
		return false, false, false, fmt.Errorf("no PoC selected in %q", raw)
	}
	return enabled, cve142748, cve105519, nil
}

func parseDuration(name, raw string, min, max time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if d < min || d > max {
		return 0, fmt.Errorf("%s must be between %s and %s", name, min, max)
	}
	return d, nil
}

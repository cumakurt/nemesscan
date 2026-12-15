// Package cli parses the nemesscan command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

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
	OpenOnly bool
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
  nemesscan --file targets.txt --port 80,443,8080
  nemesscan --target 192.0.2.10 --port 8080-8082 --json
  nemesscan --target 192.0.2.10 --poc enable

Targets are IP addresses or CIDR prefixes. A file has one target per line.
Blank lines and lines starting with # are ignored. Every address in a prefix
is scanned. IPv4 prefixes are walked without storing every address.
0.0.0.0/0 is rejected because it is the entire IPv4 address space.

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
Use --json for the full per-port records. A walked prefix keeps counts and
exposure candidates in that report, not every closed port.
Connections are direct. TLS certificate checks are disabled because targets
are raw IP addresses; by default only a public GET / is sent.

--poc enable runs the CVE-2026-142748 verification chain: it starts whoami
on the target and reads the account name back. The command is fixed; no flag
runs another one. Only a complete account name marks the host affected, and
without this switch the report has no affected value at all. This sends an
exploit request; use it only on systems you own or are written-authorized to
test.

Scan only systems you are allowed to test.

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
	openOnly := fs.Bool("open-only", false, "Accepted for compatibility; the text report already omits per-port lines")
	assumeConfirmed := fs.Bool("assume-confirmed", false, "Count every exposure candidate as confirmed (test and lab runs only)")
	pocMode := fs.String("poc", "", "Set to \"enable\" to run the whoami verification and fill affected")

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

	poc, err := parsePoc(*pocMode)
	if err != nil {
		return Config{}, &usageError{msg: err.Error()}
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
		OpenOnly: *openOnly,
		Options: scan.Options{
			Hosts:           set.Addrs,
			Spans:           set.Spans,
			Ports:           ports,
			ConnectTimeout:  connectTimeout,
			HTTPTimeout:     httpTimeout,
			Concurrency:     *concurrency,
			AssumeConfirmed: *assumeConfirmed,
			Poc:             poc,
		},
	}, nil
}

// parsePoc accepts only an explicit "enable". Any other value is a usage
// error, so a typo cannot turn the verification on or off by accident.
func parsePoc(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return false, nil
	case "enable", "enabled":
		return true, nil
	default:
		return false, fmt.Errorf("poc must be \"enable\" or empty, got %q", raw)
	}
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

// Package report prints a scan summary as text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nemesscan/internal/fingerprint"
	"nemesscan/internal/scan"
	"nemesscan/internal/style"
	"nemesscan/internal/view"
)

const (
	name = "nemesscan/1.0"
	cve  = fingerprint.CVEFramework
	// screenListLimit is the largest affected list that stays only on screen.
	// A longer list is also written to a file.
	screenListLimit = 10
)

type document struct {
	Scanner         string                `json:"scanner"`
	CVE             string                `json:"cve"`
	CVEs            []string              `json:"cves"`
	ExploitProbe    bool                  `json:"exploit_probe"`
	AssumeConfirmed bool                  `json:"assume_confirmed"`
	Poc             bool                  `json:"poc"`
	PocCommand      string                `json:"poc_command,omitempty"`
	Hosts           int64                 `json:"hosts"`
	FullResults     bool                  `json:"full_results"`
	Ports           []int                 `json:"ports"`
	Counts          scan.Counts           `json:"counts"`
	Affected        []string              `json:"affected,omitempty"`
	AffectedFile    string                `json:"affected_file,omitempty"`
	DetectedFile    string                `json:"detected_file,omitempty"`
	Results         []scan.EndpointResult `json:"results"`
}

// WriteText writes counts, progress, and confirmed hosts on one line.
// When affectedFile is set, the individual addresses stay in that file.
// Color is used only when w is a terminal.
func WriteText(w io.Writer, summary scan.Summary, affectedFile string) {
	fmt.Fprintln(w, StatusLine(w, summary, affectedFile))
}

// StatusLine is the single status line for w, colored when w is a terminal.
func StatusLine(w io.Writer, summary scan.Summary, affectedFile string) string {
	return renderLine(style.For(w), summary, affectedFile)
}

// CancelLine is the status line after Ctrl+C.
// It keeps the counts and lists exposure candidates found before the stop.
// detectedFile is set when that list was written to disk instead of the line.
func CancelLine(w io.Writer, summary scan.Summary, detectedFile string) string {
	snap := snapshot(summary, "")
	snap.Cancelled = true
	snap.ConfirmedAddrs = nil
	snap.AffectedFile = ""
	if detectedFile == "" {
		snap.DetectedAddrs = detectedHosts(summary)
	}
	return view.Line(style.For(w), snap)
}

func render(w io.Writer, p style.Painter, summary scan.Summary, affectedFile string) {
	fmt.Fprintln(w, renderLine(p, summary, affectedFile))
}

func renderLine(p style.Painter, summary scan.Summary, affectedFile string) string {
	return view.Line(p, snapshot(summary, affectedFile))
}

// FinishLine is the status line after a completed scan.
// affectedFile is the confirmed list when that list was written to disk.
// The detection file path is printed on the following line.
func FinishLine(w io.Writer, summary scan.Summary, affectedFile string) string {
	return view.Line(style.For(w), snapshot(summary, affectedFile))
}

// DetectionFileLine is the line under the status that names the detection file.
func DetectionFileLine(w io.Writer, path string) string {
	if path == "" {
		return ""
	}
	p := style.For(w)
	return p.Dim("file") + " " + p.Warn(path)
}

func snapshot(summary scan.Summary, affectedFile string) view.Snapshot {
	pocHosts := affectedHosts(summary)
	confirmed := confirmedHosts(summary)
	affectedAddrs := pocHosts
	if affectedFile != "" {
		affectedAddrs = nil
	}
	total := summary.Jobs
	dialed := summary.Dialed
	done := summary.Fingerprinted
	if total == 0 {
		total = int64(len(summary.Results))
		dialed = total
		done = summary.Counts.Open
	}
	return view.Snapshot{
		Hosts:           summary.Hosts,
		Ports:           summary.Ports,
		Dialed:          dialed,
		Total:           total,
		Open:            summary.Counts.Open,
		FingerprintDone: done,
		FingerprintDue:  summary.Counts.Open,
		HTTP:            summary.Counts.HTTP,
		IIS:             summary.Counts.IIS,
		Candidates:      summary.Counts.Candidates,
		CVE105519:       summary.Counts.CVE105519,
		Confirmed:       summary.Counts.Confirmed,
		Affected:        int64(len(pocHosts)),
		Poc:             summary.Poc,
		PocExec:         strings.TrimSpace(summary.PocCommand) != "",
		AffectedAddrs:   affectedAddrs,
		ConfirmedAddrs:  confirmed,
		AffectedFile:    affectedFile,
		AssumeConfirmed: summary.AssumeConfirmed,
	}
}

// affectedLines lists the endpoints the --poc whoami check verified.
func affectedLines(summary scan.Summary) []string {
	hosts := affectedHosts(summary)
	lines := make([]string, len(hosts))
	for i, host := range hosts {
		lines[i] = host.Addr + "  affected"
		if host.Output != "" {
			lines[i] += "  whoami=" + host.Output
		}
	}
	return lines
}

// affectedHosts returns the PoC-verified endpoints with the whoami output.
// It is empty unless --poc verified the host.
func affectedHosts(summary scan.Summary) []view.AffectedHost {
	hosts := make([]view.AffectedHost, 0)
	for _, res := range summary.Results {
		if !res.Affected {
			continue
		}
		hosts = append(hosts, view.AffectedHost{
			Addr:   net.JoinHostPort(res.IP, strconv.Itoa(res.Port)),
			Output: res.PocOutput,
		})
	}
	return hosts
}

// confirmedLabel marks a count as an assumption when --assume-confirmed set it.
func confirmedLabel(assumed bool) string {
	if assumed {
		return "confirmed (assumed)"
	}
	return "confirmed"
}

func confirmedHosts(summary scan.Summary) []string {
	return hostsWhere(summary, func(res scan.EndpointResult) bool {
		return res.Confirmed
	})
}

func detectedHosts(summary scan.Summary) []string {
	hosts := make([]string, 0)
	for _, res := range summary.Results {
		ids := exposureIDs(res)
		if len(ids) == 0 {
			continue
		}
		hosts = append(hosts, net.JoinHostPort(res.IP, strconv.Itoa(res.Port))+"  "+detectionLabel(summary.AssumeConfirmed, res)+"  "+strings.Join(ids, ","))
	}
	return hosts
}

// detectionLabel names the row in a detection list. A host that
// --assume-confirmed counted as confirmed keeps that marker there too, so the
// file does not contradict the status line.
func detectionLabel(assumed bool, res scan.EndpointResult) string {
	if assumed && res.Confirmed {
		return confirmedLabel(true)
	}
	return "exposure_candidate"
}

func exposureIDs(res scan.EndpointResult) []string {
	if len(res.Exposures) > 0 {
		return res.Exposures
	}
	switch res.Verdict {
	case fingerprint.VerdictCandidate:
		return []string{fingerprint.CVEFramework, fingerprint.CVEIISPath}
	case fingerprint.VerdictIISOnly:
		return []string{fingerprint.CVEIISPath}
	default:
		return nil
	}
}

func hostsWhere(summary scan.Summary, keep func(scan.EndpointResult) bool) []string {
	hosts := make([]string, 0)
	for _, res := range summary.Results {
		if !keep(res) {
			continue
		}
		hosts = append(hosts, net.JoinHostPort(res.IP, strconv.Itoa(res.Port)))
	}
	return hosts
}

// WriteAffectedFile saves the affected IP:port list when it is longer than 10.
// The returned path is absolute. An empty path means the list was left on screen only.
func WriteAffectedFile(dir string, summary scan.Summary) (string, error) {
	if !summary.Poc {
		return "", nil
	}
	lines := affectedLines(summary)
	if len(lines) <= screenListLimit {
		return "", nil
	}
	if dir == "" {
		dir = "."
	}
	name := fmt.Sprintf("nemesscan-affected-%s-%d.txt", time.Now().Format("20060102-150405"), os.Getpid())
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		return "", fmt.Errorf("create affected list: %w", err)
	}
	fail := func(err error) (string, error) {
		f.Close()
		return "", fmt.Errorf("write affected list: %w", err)
	}
	if _, err := fmt.Fprintln(f, "# CVE-2026-142748 hosts verified by the whoami check (--poc enable)"); err != nil {
		return fail(err)
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(f, line); err != nil {
			return fail(err)
		}
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("write affected list: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return path, nil
	}
	return abs, nil
}

// WriteDetectionReport saves every exposure candidate with IP details.
// The file name contains the local timestamp. The returned path is absolute.
// An empty path means nothing was detected.
func WriteDetectionReport(dir string, summary scan.Summary) (string, error) {
	records := detectionRecords(summary)
	if len(records) == 0 {
		return "", nil
	}
	if dir == "" {
		dir = "."
	}
	written := time.Now()
	name := fmt.Sprintf("nemesscan-detected-%s-%d.txt", written.Format("20060102-150405"), os.Getpid())
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		return "", fmt.Errorf("create detection report: %w", err)
	}
	fail := func(err error) (string, error) {
		f.Close()
		return "", fmt.Errorf("write detection report: %w", err)
	}
	header := []string{
		"# CVE-2026-142748 and CVE-2026-105519 exposure candidates",
	}
	if summary.AssumeConfirmed {
		header = append(header, "# Rows marked confirmed (assumed) were counted by --assume-confirmed for testing; headers do not prove the update is missing.")
	} else {
		header = append(header, "# These are not confirmed findings.")
	}
	header = append(header, "# written: "+written.Format(time.RFC3339))
	for _, line := range header {
		if _, err := fmt.Fprintln(f, line); err != nil {
			return fail(err)
		}
	}
	for _, rec := range records {
		if _, err := fmt.Fprintln(f); err != nil {
			return fail(err)
		}
		for _, line := range rec {
			if _, err := fmt.Fprintln(f, line); err != nil {
				return fail(err)
			}
		}
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("write detection report: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return path, nil
	}
	return abs, nil
}

func detectionRecords(summary scan.Summary) [][]string {
	records := make([][]string, 0)
	for _, res := range summary.Results {
		ids := exposureIDs(res)
		if len(ids) == 0 {
			continue
		}
		lines := []string{net.JoinHostPort(res.IP, strconv.Itoa(res.Port)) + "  " + detectionLabel(summary.AssumeConfirmed, res) + "  " + strings.Join(ids, ",")}
		if res.Scheme != "" {
			lines = append(lines, "  scheme: "+res.Scheme)
		}
		if res.Status != 0 {
			lines = append(lines, "  status: "+strconv.Itoa(res.Status))
		}
		if res.Server != "" {
			lines = append(lines, "  server: "+res.Server)
		}
		if res.Stack != "" {
			lines = append(lines, "  stack: "+res.Stack)
		}
		if len(res.Markers) > 0 {
			lines = append(lines, "  markers: "+strings.Join(res.Markers, "; "))
		}
		if res.PocStatus != "" {
			pocLine := "  poc: " + res.PocStatus
			if res.PocStatus == "verified" && res.PocOutput != "" {
				pocLine += " whoami=" + res.PocOutput
			} else if res.PocStatus == "executed" {
				pocLine += " cmd=" + res.PocCommand
			}
			if res.PocDetail != "" {
				pocLine += " (" + res.PocDetail + ")"
			}
			lines = append(lines, pocLine)
		}
		if res.Detail != "" {
			lines = append(lines, "  detail: "+res.Detail)
		}
		records = append(records, lines)
	}
	return records
}

// WriteDetectedFile saves exposure candidates when Ctrl+C leaves more than 10.
// Fewer than or equal to 10 stay on the status line. The path is absolute.
// An empty path means the list was left on screen only.
func WriteDetectedFile(dir string, summary scan.Summary) (string, error) {
	lines := detectedHosts(summary)
	if len(lines) <= screenListLimit {
		return "", nil
	}
	note := "# Found before the scan was cancelled. These are not confirmed findings."
	if summary.AssumeConfirmed {
		note = "# Found before the scan was cancelled. Rows marked confirmed (assumed) were counted by --assume-confirmed for testing; headers do not prove the update is missing."
	}
	return writeListFile(dir, "nemesscan-detected", "# CVE-2026-142748 and CVE-2026-105519 exposure candidates", note, lines)
}

func writeListFile(dir, prefix, title, note string, lines []string) (string, error) {
	if dir == "" {
		dir = "."
	}
	name := fmt.Sprintf("%s-%s-%d.txt", prefix, time.Now().Format("20060102-150405"), os.Getpid())
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		return "", fmt.Errorf("create list: %w", err)
	}
	fail := func(err error) (string, error) {
		f.Close()
		return "", fmt.Errorf("write list: %w", err)
	}
	if _, err := fmt.Fprintln(f, title); err != nil {
		return fail(err)
	}
	if note != "" {
		if _, err := fmt.Fprintln(f, note); err != nil {
			return fail(err)
		}
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(f, line); err != nil {
			return fail(err)
		}
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("write list: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return path, nil
	}
	return abs, nil
}

// anyPocProbe is true when at least one endpoint received the --poc request.
func anyPocProbe(summary scan.Summary) bool {
	for _, res := range summary.Results {
		if res.ExploitProbe {
			return true
		}
	}
	return false
}

// WriteCommandOutput prints the stdout and stderr of an operator command per
// host, one block each. It prints nothing when --cmd was not used, so the
// one-line report stays one line for a plain scan and for the whoami check.
func WriteCommandOutput(w io.Writer, summary scan.Summary) error {
	if strings.TrimSpace(summary.PocCommand) == "" {
		return nil
	}
	for _, res := range summary.Results {
		if res.PocStatus != "executed" && res.PocStatus != "failed" {
			continue
		}
		addr := net.JoinHostPort(res.IP, strconv.Itoa(res.Port))
		if _, err := fmt.Fprintf(w, "== %s  cmd: %s\n", addr, summary.PocCommand); err != nil {
			return err
		}
		if res.PocStatus != "executed" {
			fmt.Fprintf(w, "no output: %s\n", res.PocDetail)
			continue
		}
		if res.PocOutput != "" {
			fmt.Fprintln(w, res.PocOutput)
		}
		if res.PocStderr != "" {
			fmt.Fprintln(w, "--- stderr ---")
			fmt.Fprintln(w, res.PocStderr)
		}
	}
	return nil
}

// WriteJSON writes the machine-readable report.
// exploit_probe is true only when --poc sent the verification chain.
// affected is omitted unless --poc verified a host.
func WriteJSON(w io.Writer, summary scan.Summary, affectedFile, detectedFile string) error {
	lines := affectedLines(summary)
	doc := document{
		Scanner:         name,
		CVE:             cve,
		CVEs:            []string{fingerprint.CVEFramework, fingerprint.CVEIISPath},
		ExploitProbe:    anyPocProbe(summary),
		AssumeConfirmed: summary.AssumeConfirmed,
		Poc:             summary.Poc,
		PocCommand:      summary.PocCommand,
		Hosts:           summary.Hosts,
		Ports:           summary.Ports,
		Counts:          summary.Counts,
		Affected:        lines,
		AffectedFile:    affectedFile,
		DetectedFile:    detectedFile,
		FullResults:     summary.FullResults,
		Results:         summary.Results,
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// Package report prints a scan summary as text or JSON.
package report

import (
	"encoding/json"
	"errors"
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

// JSONOptions records the final state of the local report.
type JSONOptions struct {
	Cancelled    bool
	AffectedFile string
	DetectedFile string
}

type document struct {
	Cancelled       bool                  `json:"cancelled"`
	Scanner         string                `json:"scanner"`
	CVE             string                `json:"cve"`
	CVEs            []string              `json:"cves"`
	ExploitProbe    bool                  `json:"exploit_probe"`
	AssumeConfirmed bool                  `json:"assume_confirmed"`
	Poc             bool                  `json:"poc"`
	PocCommand      string                `json:"poc_command,omitempty"`
	Resumed         bool                  `json:"resumed,omitempty"`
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
func WriteText(w io.Writer, summary scan.Summary, affectedFile string) error {
	_, err := fmt.Fprintln(w, StatusLine(w, summary, affectedFile))
	return err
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
	snap.AffectedAddrs = nil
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
	// A failed file write must not dump a long list of accounts to stdout.
	if affectedFile != "" || len(pocHosts) > screenListLimit {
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

// Only the explicit JSON output can include account names in this list.
func affectedLines(summary scan.Summary, includeAccount bool) []string {
	hosts := affectedHosts(summary)
	lines := make([]string, len(hosts))
	for i, host := range hosts {
		lines[i] = host.Addr + "  affected"
		if includeAccount && host.Output != "" {
			lines[i] += "  whoami=" + host.Output
		}
	}
	return lines
}

// Never treat arbitrary command output as an account name.
func affectedHosts(summary scan.Summary) []view.AffectedHost {
	hosts := make([]view.AffectedHost, 0)
	for _, res := range summary.Results {
		if !res.Affected {
			continue
		}
		host := view.AffectedHost{Addr: net.JoinHostPort(res.IP, strconv.Itoa(res.Port))}
		if res.PocStatus == "verified" {
			host.Output = res.PocOutput
		}
		hosts = append(hosts, host)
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
	lines := affectedLines(summary, false)
	if len(lines) <= screenListLimit {
		return "", nil
	}
	return writeListFile(dir, "nemesscan-affected", "# CVE-2026-142748 affected endpoints", "", lines)
}

// Publish a private file only after a successful write and close. A hard
// link creates the final name without replacing an existing file or symlink.
func writePrivateReport(path string, write func(io.Writer) error) (published string, err error) {
	path, err = filepath.Abs(path)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".nemesscan-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temporary report: %w", err)
	}
	defer func() {
		if removeErr := os.Remove(f.Name()); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("remove temporary report: %w", removeErr))
		}
	}()
	writeErr := write(f)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return "", fmt.Errorf("write report: %w", err)
	}
	if err := os.Link(f.Name(), path); err != nil {
		return "", fmt.Errorf("publish report: %w", err)
	}
	return path, nil
}

func writeLines(w io.Writer, lines []string) error {
	for _, line := range lines {
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}

// WriteDetectionReport saves every exposure candidate with IP details.
// The file name contains the local timestamp. The returned path is absolute.
// An empty path means nothing was detected.
func WriteDetectionReport(dir string, summary scan.Summary) (string, error) {
	records := detectionRecords(summary)
	if len(records) == 0 {
		return "", nil
	}
	written := time.Now()
	name := fmt.Sprintf("nemesscan-detected-%s-%d.txt", written.Format("20060102-150405"), os.Getpid())
	path := filepath.Join(dir, name)
	header := []string{
		"# CVE-2026-142748 and CVE-2026-105519 exposure candidates",
	}
	if summary.AssumeConfirmed {
		header = append(header, "# Rows marked confirmed (assumed) were counted by --assume-confirmed for testing; headers do not prove the update is missing.")
	} else {
		header = append(header, "# These are not confirmed findings.")
	}
	header = append(header, "# written: "+written.Format(time.RFC3339))
	return writePrivateReport(path, func(w io.Writer) error {
		if err := writeLines(w, header); err != nil {
			return err
		}
		for _, rec := range records {
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
			if err := writeLines(w, rec); err != nil {
				return err
			}
		}
		return nil
	})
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
			// Both free-text detail fields can contain sensitive output.
			lines = append(lines, "  poc: "+res.PocStatus)
		} else if res.Detail != "" {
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
	name := fmt.Sprintf("%s-%s-%d.txt", prefix, time.Now().Format("20060102-150405"), os.Getpid())
	header := []string{title}
	if note != "" {
		header = append(header, note)
	}
	return writePrivateReport(filepath.Join(dir, name), func(w io.Writer) error {
		if err := writeLines(w, header); err != nil {
			return err
		}
		return writeLines(w, lines)
	})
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
			if _, err := fmt.Fprintf(w, "no output: %s\n", res.PocDetail); err != nil {
				return err
			}
			continue
		}
		if res.PocOutput != "" {
			if _, err := fmt.Fprintln(w, res.PocOutput); err != nil {
				return err
			}
		}
		if res.PocStderr != "" {
			if err := writeLines(w, []string{"--- stderr ---", res.PocStderr}); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteJSON writes the machine-readable report.
// exploit_probe is true only when --poc sent the verification chain.
// affected is omitted unless --poc verified a host.
func WriteJSON(w io.Writer, summary scan.Summary, opt JSONOptions) error {
	if opt.Cancelled {
		opt.AffectedFile = ""
	}
	lines := affectedLines(summary, true)
	doc := document{
		Cancelled:       opt.Cancelled,
		Scanner:         name,
		CVE:             cve,
		CVEs:            []string{fingerprint.CVEFramework, fingerprint.CVEIISPath},
		ExploitProbe:    anyPocProbe(summary),
		AssumeConfirmed: summary.AssumeConfirmed,
		Poc:             summary.Poc,
		PocCommand:      summary.PocCommand,
		Resumed:         summary.Resumed,
		Hosts:           summary.Hosts,
		Ports:           summary.Ports,
		Counts:          summary.Counts,
		Affected:        lines,
		AffectedFile:    opt.AffectedFile,
		DetectedFile:    opt.DetectedFile,
		FullResults:     summary.FullResults,
		Results:         summary.Results,
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

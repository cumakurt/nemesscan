package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"nemesscan/internal/fingerprint"
	"nemesscan/internal/scan"
	"nemesscan/internal/style"
	"nemesscan/internal/view"
)

func TestTextAndJSONDoNotConfirmTheFinding(t *testing.T) {
	summary := scan.Summary{
		Hosts: 1,
		Ports: []int{80, 443},
		Results: []scan.EndpointResult{
			{
				IP: "192.0.2.10", Port: 80, Open: false,
				Verdict: scan.VerdictClosed, Detail: "TCP connect failed (closed or filtered).",
			},
			{
				IP: "192.0.2.10", Port: 443, Open: true, Scheme: "https", Status: 200,
				Server: "Microsoft-IIS/10.0",
				Stack:  "Microsoft IIS/10.0 + ASP.NET Framework 4.0.30319",
				IIS:    true, ASPNETFramework: true,
				Markers: []string{"Server=Microsoft-IIS/10.0", "X-AspNet-Version=4.0.30319"},
				Verdict: fingerprint.VerdictCandidate,
				Detail:  "not confirmed",
			},
		},
		Counts: scan.Counts{Open: 1, HTTP: 1, IIS: 1, Candidates: 1, Confirmed: 0},
	}

	var text bytes.Buffer
	WriteText(&text, summary, "")
	got := text.String()
	for _, want := range []string{"nemesscan", "CVE-2026-142748", "CVE-2026-105519", "hosts", "80,443", "confirmed", "connect ", "fingerprint "} {
		if !strings.Contains(got, want) {
			t.Fatalf("text report missing %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "\n") != 1 || strings.Contains(got, "\r") {
		t.Fatalf("text report should be one line: %q", got)
	}
	for _, noise := range []string{"closed", "Microsoft IIS", "possible, not confirmed", "192.0.2.10", "affected", "VULNERABLE", "\x1b["} {
		if strings.Contains(got, noise) {
			t.Fatalf("text report contains %q:\n%s", noise, got)
		}
	}

	confirmed := summary
	confirmed.Results = append([]scan.EndpointResult(nil), summary.Results...)
	confirmed.Results[1].Confirmed = true
	confirmed.Counts.Confirmed = 1
	var one bytes.Buffer
	WriteText(&one, confirmed, "")
	if strings.Count(one.String(), "\n") != 1 {
		t.Fatalf("confirmed report should be one line: %q", one.String())
	}
	if !strings.Contains(one.String(), "192.0.2.10:443") || !strings.Contains(one.String(), "confirmed") {
		t.Fatalf("confirmed host missing:\n%s", one.String())
	}
	if strings.Contains(one.String(), "closed") || strings.Contains(one.String(), confirmed.Results[1].Detail) {
		t.Fatalf("confirmed report is noisy:\n%s", one.String())
	}

	var raw bytes.Buffer
	if err := WriteJSON(&raw, summary, JSONOptions{}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ExploitProbe bool     `json:"exploit_probe"`
		Poc          bool     `json:"poc"`
		CVE          string   `json:"cve"`
		CVEs         []string `json:"cves"`
		Counts       struct {
			Confirmed int `json:"confirmed"`
		} `json:"counts"`
		Affected []string `json:"affected"`
		Results  []struct {
			Confirmed    bool   `json:"confirmed"`
			ExploitProbe bool   `json:"exploit_probe"`
			Verdict      string `json:"verdict"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.ExploitProbe || doc.Poc || doc.CVE != cve || doc.Counts.Confirmed != 0 || len(doc.CVEs) != 2 || doc.CVEs[0] != fingerprint.CVEFramework || doc.CVEs[1] != fingerprint.CVEIISPath {
		t.Fatalf("document: %+v", doc)
	}
	if len(doc.Results) != 2 || doc.Results[1].Confirmed || doc.Results[1].ExploitProbe || doc.Results[1].Verdict != fingerprint.VerdictCandidate {
		t.Fatalf("results: %+v", doc.Results)
	}
	if len(doc.Affected) != 0 {
		t.Fatalf("a scan without --poc listed an affected host: %+v", doc.Affected)
	}
	// The affected key must be absent, not merely empty.
	if strings.Contains(raw.String(), `"affected"`) {
		t.Fatalf("a scan without --poc wrote an affected key:\n%s", raw.String())
	}
}

func TestAssumeConfirmedIsMarkedInEveryReport(t *testing.T) {
	summary := scan.Summary{
		AssumeConfirmed: true,
		Results: []scan.EndpointResult{{
			IP: "192.0.2.10", Port: 443, Open: true, Scheme: "https", Status: 200,
			Confirmed: true, AssumedConfirmed: true,
			Verdict: fingerprint.VerdictCandidate,
		}},
		Counts: scan.Counts{Open: 1, HTTP: 1, Confirmed: 1},
	}

	var text bytes.Buffer
	WriteText(&text, summary, "")
	if !strings.Contains(text.String(), "192.0.2.10:443 confirmed (assumed)") {
		t.Fatalf("text report did not mark the assumption:\n%s", text.String())
	}

	var raw bytes.Buffer
	if err := WriteJSON(&raw, summary, JSONOptions{}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		AssumeConfirmed bool     `json:"assume_confirmed"`
		Affected        []string `json:"affected"`
		Results         []struct {
			AssumedConfirmed bool `json:"assumed_confirmed"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.AssumeConfirmed {
		t.Fatalf("document: %+v", doc)
	}
	// --assume-confirmed fills confirmed, never affected: affected is reserved
	// for the --poc verification.
	if len(doc.Affected) != 0 {
		t.Fatalf("an assumed host was listed as affected: %+v", doc.Affected)
	}
	if len(doc.Results) != 1 || !doc.Results[0].AssumedConfirmed {
		t.Fatalf("results: %+v", doc.Results)
	}

	many := scan.Summary{AssumeConfirmed: true}
	for i := 0; i < 11; i++ {
		many.Results = append(many.Results, scan.EndpointResult{
			IP: "192.0.2." + itoa(i+1), Port: 80, Confirmed: true, AssumedConfirmed: true,
			Verdict: fingerprint.VerdictCandidate,
		})
	}
	path, err := WriteAffectedFile(t.TempDir(), many)
	if err != nil {
		t.Fatal(err)
	}
	if path != "" {
		t.Fatalf("assumed hosts were written to the affected file %s", path)
	}

	detected, err := WriteDetectionReport(t.TempDir(), summary)
	if err != nil {
		t.Fatal(err)
	}
	detectedBody, err := os.ReadFile(detected)
	if err != nil {
		t.Fatal(err)
	}
	detectedText := string(detectedBody)
	if !strings.Contains(detectedText, "192.0.2.10:443  confirmed (assumed)") {
		t.Fatalf("detection report still calls the host a candidate:\n%s", detectedText)
	}
	if !strings.Contains(detectedText, "assume-confirmed") {
		t.Fatalf("detection report header did not mark the assumption:\n%s", detectedText)
	}

	cancelled, err := WriteDetectedFile(t.TempDir(), many)
	if err != nil {
		t.Fatal(err)
	}
	cancelledBody, err := os.ReadFile(cancelled)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cancelledBody), "192.0.2.1:80  confirmed (assumed)") {
		t.Fatalf("cancel list still calls the host a candidate:\n%s", cancelledBody)
	}
}

func TestPrivateReports(t *testing.T) {
	summary := scan.Summary{Poc: true}
	for i := 1; i <= 11; i++ {
		summary.Results = append(summary.Results, scan.EndpointResult{
			IP: "192.0.2." + itoa(i), Port: 80, Verdict: fingerprint.VerdictCandidate,
			Affected: true, PocStatus: "executed", PocCommand: "secret-command",
			PocOutput: "secret-output\nsecond line", PocStderr: "secret-error",
			Detail: "secret-detail", PocDetail: "secret-reason",
		})
	}
	summary.Results[0].PocStatus = "verified"
	summary.Results[0].PocOutput = "secret-account"
	summary.Results = append(summary.Results, scan.EndpointResult{
		IP: "192.0.2.12", Port: 80, Verdict: fingerprint.VerdictCandidate,
		PocStatus: "failed", PocDetail: "secret-failure",
	})
	for name, write := range map[string]func(string, scan.Summary) (string, error){
		"detection": WriteDetectionReport,
		"affected":  WriteAffectedFile,
		"cancelled": WriteDetectedFile,
	} {
		t.Run(name, func(t *testing.T) {
			path, err := write(t.TempDir(), summary)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
				t.Fatalf("group or other access: %o", info.Mode().Perm())
			}
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(body, []byte("secret-")) {
				t.Fatal("sensitive data leaked to the automatic report")
			}
		})
	}
}

func TestPrivateReportDoesNotOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.txt")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := writePrivateReport(path, func(w io.Writer) error {
		_, err := io.WriteString(w, "replacement")
		return err
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected existing file error, got %v", err)
	}
	if body, err := os.ReadFile(path); err != nil || string(body) != "original" {
		t.Fatalf("existing report changed: %q, %v", body, err)
	}
}

func TestAffectedFileWhenListExceedsTen(t *testing.T) {
	unconfirmed := scan.Summary{Results: make([]scan.EndpointResult, 0, 11)}
	summary := scan.Summary{Poc: true, Counts: scan.Counts{Affected: 11}, Results: make([]scan.EndpointResult, 0, 11)}
	for i := 0; i < 11; i++ {
		base := scan.EndpointResult{
			IP:      "192.0.2." + itoa(i+1),
			Port:    80,
			Open:    true,
			Verdict: fingerprint.VerdictCandidate,
		}
		unconfirmed.Results = append(unconfirmed.Results, base)
		base.Affected = true
		base.PocStatus = "verified"
		base.PocOutput = "iis apppool\\defaultapppool"
		summary.Results = append(summary.Results, base)
	}
	dir := t.TempDir()
	skipped, err := WriteAffectedFile(dir, unconfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != "" {
		t.Fatalf("hosts without a poc verification were written to %s", skipped)
	}
	path, err := WriteAffectedFile(dir, summary)
	if err != nil {
		t.Fatal(err)
	}
	if path == "" || !filepath.IsAbs(path) {
		t.Fatalf("path: %q", path)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, "affected endpoints") || strings.Contains(text, "whoami") || strings.Contains(text, "defaultapppool") {
		t.Fatalf("invalid or unredacted list:\n%s", text)
	}
	for i := 1; i <= 11; i++ {
		line := "192.0.2." + itoa(i) + ":80  affected\n"
		if !strings.Contains(text, line) {
			t.Fatalf("file missing %s\n%s", line, text)
		}
	}

	var screen bytes.Buffer
	WriteText(&screen, summary, path)
	got := screen.String()
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "file") || !strings.Contains(got, path) {
		t.Fatalf("screen report:\n%s", got)
	}
	if strings.Contains(got, "192.0.2.11:80") {
		t.Fatalf("long confirmed list was printed on screen:\n%s", got)
	}

	short := summary
	short.Results = summary.Results[:10]
	empty, err := WriteAffectedFile(dir, short)
	if err != nil {
		t.Fatal(err)
	}
	if empty != "" {
		t.Fatalf("10 affected hosts should not create a file, got %s", empty)
	}
}

func TestSeverityColors(t *testing.T) {
	summary := scan.Summary{
		Hosts: 1,
		Ports: []int{443},
		Counts: scan.Counts{
			Open: 1, HTTP: 1, IIS: 1, Candidates: 1, Confirmed: 0,
		},
	}
	var clear bytes.Buffer
	render(&clear, style.On(), summary, "")
	if !strings.Contains(clear.String(), "\x1b[92m0\x1b[0m") {
		t.Fatalf("a zero confirmed count should be green:\n%s", clear.String())
	}
	if !strings.Contains(clear.String(), "\x1b[93m1\x1b[0m") {
		t.Fatalf("an exposure candidate should be yellow:\n%s", clear.String())
	}
	if strings.Contains(clear.String(), "\x1b[1;91m") {
		t.Fatalf("nothing confirmed should be red:\n%s", clear.String())
	}

	summary.Counts.Confirmed = 1
	summary.Results = []scan.EndpointResult{{
		IP: "192.0.2.10", Port: 443, Confirmed: true,
	}}
	var hit bytes.Buffer
	render(&hit, style.On(), summary, "")
	if !strings.Contains(hit.String(), "\x1b[1;91m192.0.2.10:443\x1b[0m") || !strings.Contains(hit.String(), "\x1b[1;91mconfirmed\x1b[0m") {
		t.Fatalf("confirmed host should be red:\n%s", hit.String())
	}
}

func TestCancelListsDetections(t *testing.T) {
	summary := scan.Summary{
		Hosts: 3,
		Ports: []int{80},
		Results: []scan.EndpointResult{
			{IP: "192.0.2.1", Port: 80, IIS: true, ASPNETFramework: true, Verdict: fingerprint.VerdictCandidate},
			{IP: "192.0.2.2", Port: 80, IIS: true, Verdict: fingerprint.VerdictIISOnly},
			{IP: "192.0.2.3", Port: 80, Open: false, Verdict: scan.VerdictClosed},
		},
		Counts: scan.Counts{Open: 2, HTTP: 2, IIS: 2, Candidates: 1, CVE105519: 2},
	}
	var screen bytes.Buffer
	fmtLine := CancelLine(&screen, summary, "")
	if strings.Count(fmtLine, "\n") != 0 || strings.Contains(fmtLine, "\r") {
		t.Fatalf("cancel line should be one line: %q", fmtLine)
	}
	if !strings.Contains(fmtLine, "cancelled") || !strings.Contains(fmtLine, "192.0.2.1:80") || !strings.Contains(fmtLine, "exposure_candidate") {
		t.Fatalf("detection missing:\n%s", fmtLine)
	}
	if !strings.Contains(fmtLine, "192.0.2.1:80  exposure_candidate  "+fingerprint.CVEFramework+","+fingerprint.CVEIISPath) {
		t.Fatalf("framework host should list both CVEs:\n%s", fmtLine)
	}
	if !strings.Contains(fmtLine, "192.0.2.2:80  exposure_candidate  "+fingerprint.CVEIISPath) {
		t.Fatalf("IIS without ASP.NET Framework should list CVE-2026-105519:\n%s", fmtLine)
	}
	if strings.Contains(fmtLine, "192.0.2.2:80  exposure_candidate  "+fingerprint.CVEFramework) || strings.Contains(fmtLine, "192.0.2.3:80") {
		t.Fatalf("closed port or the wrong CVE was listed:\n%s", fmtLine)
	}
	if strings.Contains(fmtLine, "\x1b[") {
		t.Fatalf("plain writer was colored:\n%s", fmtLine)
	}

	var colored bytes.Buffer
	render(&colored, style.On(), summary, "")
	// The normal report still does not list an unconfirmed candidate.
	if strings.Contains(colored.String(), "192.0.2.1:80") {
		t.Fatalf("normal report listed an unconfirmed host:\n%s", colored.String())
	}
	snap := snapshot(summary, "")
	snap.Cancelled = true
	snap.ConfirmedAddrs = nil
	snap.DetectedAddrs = detectedHosts(summary)
	gotColor := view.Line(style.On(), snap)
	if !strings.Contains(gotColor, "\x1b[93m192.0.2.1:80") || strings.Contains(gotColor, "\x1b[1;91m") {
		t.Fatalf("candidate should be yellow and not confirmed-red:\n%s", gotColor)
	}

	many := scan.Summary{Results: make([]scan.EndpointResult, 0, 11)}
	for i := 0; i < 11; i++ {
		many.Results = append(many.Results, scan.EndpointResult{
			IP: "192.0.2." + itoa(i+1), Port: 80, Verdict: fingerprint.VerdictCandidate,
		})
	}
	dir := t.TempDir()
	path, err := WriteDetectedFile(dir, summary)
	if err != nil {
		t.Fatal(err)
	}
	if path != "" {
		t.Fatalf("one candidate created %s", path)
	}
	path, err = WriteDetectedFile(dir, many)
	if err != nil {
		t.Fatal(err)
	}
	if path == "" || !filepath.IsAbs(path) {
		t.Fatalf("path: %q", path)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, "exposure candidates") || !strings.Contains(text, "not confirmed") {
		t.Fatalf("file header:\n%s", text)
	}
	if !strings.Contains(text, "192.0.2.11:80  exposure_candidate") {
		t.Fatalf("file missing candidate:\n%s", text)
	}
	if strings.Contains(text, "# CVE-2026-142748 confirmed findings") {
		t.Fatalf("detection file was marked confirmed:\n%s", text)
	}
	got := CancelLine(&bytes.Buffer{}, many, path)
	fileLine := DetectionFileLine(&bytes.Buffer{}, path)
	if strings.Count(got, "\n") != 0 || strings.Contains(got, path) || strings.Contains(got, "192.0.2.11:80") {
		t.Fatalf("long detection list stayed on the status line:\n%s", got)
	}
	if strings.Count(fileLine, "\n") != 0 || !strings.Contains(fileLine, path) || !strings.HasPrefix(fileLine, "file ") {
		t.Fatalf("detection path line:\n%s", fileLine)
	}
}

func TestDetectionReportWritesIPDetails(t *testing.T) {
	summary := scan.Summary{
		Results: []scan.EndpointResult{
			{
				IP: "192.0.2.10", Port: 80, Open: false,
				Verdict: scan.VerdictClosed,
			},
			{
				IP: "192.0.2.10", Port: 443, Scheme: "https", Status: 200,
				Server:    "Microsoft-IIS/10.0",
				Stack:     "Microsoft IIS/10.0 + ASP.NET Framework 4.0.30319",
				Markers:   []string{"Server=Microsoft-IIS/10.0", "X-AspNet-Version=4.0.30319"},
				Exposures: []string{fingerprint.CVEFramework, fingerprint.CVEIISPath},
				Detail:    "not confirmed",
			},
		},
	}
	dir := t.TempDir()
	path, err := WriteDetectionReport(dir, summary)
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(path)
	prefix := "nemesscan-detected-"
	if path == "" || !filepath.IsAbs(path) || !strings.HasPrefix(base, prefix) || len(base) < len(prefix)+16 {
		t.Fatalf("path: %q", path)
	}
	stamp := base[len(prefix) : len(prefix)+15]
	if stamp[8] != '-' || !digits(stamp[:8]) || !digits(stamp[9:]) {
		t.Fatalf("timestamp %q in %s", stamp, base)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{
		"# written: ",
		"not confirmed",
		"192.0.2.10:443  exposure_candidate  CVE-2026-142748,CVE-2026-105519",
		"  scheme: https",
		"  status: 200",
		"  server: Microsoft-IIS/10.0",
		"  stack: Microsoft IIS/10.0 + ASP.NET Framework 4.0.30319",
		"  markers: Server=Microsoft-IIS/10.0; X-AspNet-Version=4.0.30319",
		"  detail: not confirmed",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("report missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "192.0.2.10:80") || strings.Contains(text, "# CVE-2026-142748 confirmed findings") {
		t.Fatalf("report listed a non-detection or a confirmed header:\n%s", text)
	}

	var line bytes.Buffer
	got := FinishLine(&line, summary, "")
	fileLine := DetectionFileLine(&line, path)
	if strings.Count(got, "\n") != 0 || strings.Contains(got, path) || strings.Contains(got, "192.0.2.10:443") {
		t.Fatalf("status line should not list the detection file:\n%s", got)
	}
	if strings.Count(fileLine, "\n") != 0 || !strings.Contains(fileLine, path) || !strings.HasPrefix(fileLine, "file ") {
		t.Fatalf("detection path should be its own line:\n%s", fileLine)
	}

	empty, err := WriteDetectionReport(dir, scan.Summary{})
	if err != nil {
		t.Fatal(err)
	}
	if empty != "" {
		t.Fatalf("empty detection created %s", empty)
	}
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestPocVerificationFillsAffected(t *testing.T) {
	summary := scan.Summary{
		Poc:    true,
		Hosts:  1,
		Ports:  []int{80},
		Counts: scan.Counts{Open: 1, HTTP: 1, IIS: 1, Candidates: 1, CVE105519: 1, Affected: 1},
		Results: []scan.EndpointResult{{
			IP: "192.0.2.10", Port: 80, Open: true, Scheme: "http", Status: 200,
			Server: "Microsoft-IIS/10.0", IIS: true, ASPNETFramework: true,
			Verdict:      fingerprint.VerdictCandidate,
			ExploitProbe: true,
			Affected:     true,
			PocStatus:    "verified",
			PocOutput:    "iis apppool\\defaultapppool",
			Detail:       "verified",
		}},
	}

	var text bytes.Buffer
	WriteText(&text, summary, "")
	got := text.String()
	if !strings.Contains(got, "affected 1") {
		t.Fatalf("affected count missing:\n%s", got)
	}
	if !strings.Contains(got, "192.0.2.10:80 affected whoami=iis apppool\\defaultapppool") {
		t.Fatalf("verified account missing from the line:\n%s", got)
	}

	var raw bytes.Buffer
	if err := WriteJSON(&raw, summary, JSONOptions{}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Poc          bool     `json:"poc"`
		ExploitProbe bool     `json:"exploit_probe"`
		Affected     []string `json:"affected"`
		Counts       struct {
			Affected int `json:"affected"`
		} `json:"counts"`
		Results []struct {
			Affected  bool   `json:"affected"`
			Poc       string `json:"poc"`
			PocOutput string `json:"poc_output"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Poc || !doc.ExploitProbe || doc.Counts.Affected != 1 {
		t.Fatalf("document: %+v", doc)
	}
	if len(doc.Affected) != 1 || doc.Affected[0] != "192.0.2.10:80  affected  whoami=iis apppool\\defaultapppool" {
		t.Fatalf("affected: %+v", doc.Affected)
	}
	if len(doc.Results) != 1 || !doc.Results[0].Affected || doc.Results[0].Poc != "verified" || doc.Results[0].PocOutput != "iis apppool\\defaultapppool" {
		t.Fatalf("results: %+v", doc.Results)
	}

	// A failed verification stays out of affected but is still reported.
	summary.Results[0].Affected = false
	summary.Results[0].PocStatus = "failed"
	summary.Results[0].PocOutput = ""
	summary.Counts.Affected = 0
	var failed bytes.Buffer
	if err := WriteJSON(&failed, summary, JSONOptions{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(failed.String(), `"affected":`) {
		t.Fatalf("a failed verification wrote an affected key:\n%s", failed.String())
	}

	detected, err := WriteDetectionReport(t.TempDir(), scan.Summary{
		Poc: true,
		Results: []scan.EndpointResult{{
			IP: "192.0.2.10", Port: 80, Scheme: "http",
			Exposures: []string{fingerprint.CVEFramework, fingerprint.CVEIISPath},
			PocStatus: "verified", PocOutput: "corp\\jdoe",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(detected)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "  poc: verified\n") || strings.Contains(string(body), "jdoe") {
		t.Fatalf("expected just the status in the detection report:\n%s", body)
	}
}

func TestCommandOutputPrintsPerHostBlocks(t *testing.T) {
	summary := scan.Summary{
		Poc:        true,
		PocCommand: "whoami /all",
		Results: []scan.EndpointResult{
			{
				IP: "192.0.2.10", Port: 80, Affected: true,
				PocStatus: "executed", PocCommand: "whoami /all",
				PocOutput: "nt authority\\system", PocStderr: "warning",
			},
			{
				IP: "192.0.2.11", Port: 80,
				PocStatus: "failed", PocDetail: "no landing page",
			},
		},
	}
	var buf bytes.Buffer
	if err := WriteCommandOutput(&buf, summary); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{
		"== 192.0.2.10:80  cmd: whoami /all",
		"nt authority\\system",
		"--- stderr ---",
		"warning",
		"== 192.0.2.11:80  cmd: whoami /all",
		"no output: no landing page",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}

	// The verification path keeps the one-line report.
	var none bytes.Buffer
	if err := WriteCommandOutput(&none, scan.Summary{Poc: true}); err != nil {
		t.Fatal(err)
	}
	if none.Len() != 0 {
		t.Fatalf("output for a scan without --cmd:\n%s", none.String())
	}

	summary.Results = summary.Results[:1]
	var raw bytes.Buffer
	if err := WriteJSON(&raw, summary, JSONOptions{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw.String(), "whoami=") {
		t.Fatal("command output was labeled as an account")
	}
	var doc struct {
		PocCommand string `json:"poc_command"`
		Results    []struct {
			PocStatus  string `json:"poc"`
			PocCommand string `json:"poc_command"`
			PocOutput  string `json:"poc_output"`
			PocStderr  string `json:"poc_stderr"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.PocCommand != "whoami /all" || len(doc.Results) != 1 {
		t.Fatalf("document: %+v", doc)
	}
	r := doc.Results[0]
	if r.PocStatus != "executed" || r.PocCommand != "whoami /all" || r.PocOutput == "" || r.PocStderr != "warning" {
		t.Fatalf("result: %+v", r)
	}
}

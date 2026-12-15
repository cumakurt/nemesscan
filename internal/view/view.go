// Package view formats the one-line scan status shared by progress and the report.
package view

import (
	"strconv"
	"strings"

	"nemesscan/internal/style"
)

const cve = "CVE-2026-142748"

// Snapshot is one moment of a scan, including the finished summary.
type Snapshot struct {
	Hosts           int64
	Ports           []int
	Dialed          int64
	Total           int64
	Open            int64
	FingerprintDone int64
	FingerprintDue  int64
	HTTP            int64
	IIS             int64
	Candidates      int64
	Confirmed       int64
	Affected        int64
	ConfirmedAddrs  []string
	AffectedFile    string
	// Cancelled is set when the operator stopped the scan.
	// DetectedAddrs and DetectedFile are exposure candidates kept up to that moment.
	Cancelled     bool
	DetectedAddrs []string
	DetectedFile  string
}

// Line renders information and progress on a single line.
func Line(p style.Painter, s Snapshot) string {
	var b strings.Builder
	b.WriteString(p.Bold("nemesscan"))
	b.WriteString("  ")
	b.WriteString(p.Dim(cve))
	field(&b, p, "hosts", p.Info(strconv.FormatInt(s.Hosts, 10)))
	field(&b, p, "ports", p.Info(joinPorts(s.Ports)))
	field(&b, p, "connect", p.Info(strconv.FormatInt(s.Dialed, 10))+"/"+p.Dim(strconv.FormatInt(s.Total, 10)))
	field(&b, p, "open", p.Info(strconv.FormatInt(s.Open, 10)))
	field(&b, p, "fingerprint", p.Info(strconv.FormatInt(s.FingerprintDone, 10))+"/"+p.Dim(strconv.FormatInt(s.FingerprintDue, 10)))
	field(&b, p, "http", p.Info(strconv.FormatInt(s.HTTP, 10)))
	field(&b, p, "iis", p.Hot(s.IIS, p.Warn))
	field(&b, p, "candidates", p.Hot(s.Candidates, p.Warn))
	field(&b, p, "confirmed", p.Hot(s.Confirmed, p.Critical))
	field(&b, p, "affected", p.Hot(s.Affected, p.Critical))
	if s.Cancelled {
		b.WriteString("  ")
		b.WriteString(p.Warn("cancelled"))
	}
	if s.DetectedFile != "" {
		b.WriteString("  ")
		b.WriteString(p.Dim("file"))
		b.WriteByte(' ')
		b.WriteString(p.Warn(s.DetectedFile))
		return b.String()
	}
	for _, addr := range s.DetectedAddrs {
		b.WriteString("  ")
		b.WriteString(p.Warn(addr))
		b.WriteByte(' ')
		b.WriteString(p.Warn("exposure_candidate"))
	}
	if s.AffectedFile != "" {
		b.WriteString("  ")
		b.WriteString(p.Dim("file"))
		b.WriteByte(' ')
		b.WriteString(p.Critical(s.AffectedFile))
		return b.String()
	}
	for _, addr := range s.ConfirmedAddrs {
		b.WriteString("  ")
		b.WriteString(p.Critical(addr))
		b.WriteByte(' ')
		b.WriteString(p.Critical("confirmed"))
	}
	return b.String()
}

func field(b *strings.Builder, p style.Painter, label, value string) {
	b.WriteString("  ")
	b.WriteString(p.Dim(label))
	b.WriteByte(' ')
	b.WriteString(value)
}

func joinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = strconv.Itoa(port)
	}
	return strings.Join(parts, ",")
}

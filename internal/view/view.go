// Package view formats the one-line scan status shared by progress and the report.
package view

import (
	"strconv"
	"strings"

	"nemesscan/internal/style"
)

// AffectedHost is one host whose whoami verification succeeded.
type AffectedHost struct {
	Addr string
	// Output is the account name whoami printed on the target.
	Output string
}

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
	CVE105519       int64
	Confirmed       int64
	// Poc enables the affected field and list. Without it the report has no
	// affected value at all.
	Poc bool
	// PocExec is true when an operator command ran, so the account name is not
	// on the line; its output is printed as a block below the status line.
	PocExec        bool
	Affected       int64
	AffectedAddrs  []AffectedHost
	ConfirmedAddrs []string
	AffectedFile   string
	// AssumeConfirmed labels confirmed counts as assumptions from
	// --assume-confirmed.
	AssumeConfirmed bool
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
	field(&b, p, "hosts", p.Info(strconv.FormatInt(s.Hosts, 10)))
	field(&b, p, "ports", p.Info(joinPorts(s.Ports)))
	field(&b, p, "connect", p.Info(strconv.FormatInt(s.Dialed, 10))+"/"+p.Dim(strconv.FormatInt(s.Total, 10)))
	field(&b, p, "open", p.Info(strconv.FormatInt(s.Open, 10)))
	field(&b, p, "fingerprint", p.Info(strconv.FormatInt(s.FingerprintDone, 10))+"/"+p.Dim(strconv.FormatInt(s.FingerprintDue, 10)))
	field(&b, p, "http", p.Info(strconv.FormatInt(s.HTTP, 10)))
	field(&b, p, "iis", p.Hot(s.IIS, p.Warn))
	field(&b, p, "CVE-2026-142748", p.Hot(s.Candidates, p.Warn))
	field(&b, p, "CVE-2026-105519", p.Hot(s.CVE105519, p.Warn))
	field(&b, p, "confirmed", p.Hot(s.Confirmed, p.Critical))
	if s.Poc {
		field(&b, p, "affected", p.Hot(s.Affected, p.Critical))
	}
	if s.Cancelled {
		b.WriteString("  ")
		b.WriteString(p.Warn("cancelled"))
	}
	for _, addr := range s.DetectedAddrs {
		b.WriteString("  ")
		b.WriteString(p.Warn(addr))
	}
	if s.AffectedFile != "" {
		b.WriteString("  ")
		b.WriteString(p.Dim("file"))
		b.WriteByte(' ')
		b.WriteString(p.Critical(s.AffectedFile))
	} else if s.Poc {
		for _, host := range s.AffectedAddrs {
			b.WriteString("  ")
			b.WriteString(p.Critical(host.Addr))
			b.WriteByte(' ')
			b.WriteString(p.Critical("affected"))
			if host.Output != "" && !s.PocExec {
				b.WriteString(p.Dim(" whoami="))
				b.WriteString(host.Output)
			}
		}
	}
	for _, addr := range s.ConfirmedAddrs {
		b.WriteString("  ")
		b.WriteString(p.Critical(addr))
		b.WriteByte(' ')
		b.WriteString(p.Critical("confirmed"))
		if s.AssumeConfirmed {
			b.WriteString(p.Critical(" (assumed)"))
		}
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

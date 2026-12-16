// Package scan connects to TCP ports and fingerprints open HTTP services
// at the same time.
package scan

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nemesscan/internal/fingerprint"
	"nemesscan/internal/poc"
	"nemesscan/internal/style"
	"nemesscan/internal/targets"
	"nemesscan/internal/view"
)

const (
	// VerdictClosed means the TCP connect failed.
	VerdictClosed = "closed"
	// VerdictNoHTTP means the port accepted TCP but did not speak HTTP or HTTPS.
	VerdictNoHTTP = "no_http"
	// VerdictCancelled means the scan stopped before this target was finished.
	VerdictCancelled = "cancelled"
)

// EndpointResult is one IP and port after both scan phases.
// Affected is set only when --poc enable verified the host with the fixed
// whoami check. Confirmed stays false unless --assume-confirmed is set; that
// flag confirms exposure candidates for test runs without proving the update
// is missing. ExploitProbe mirrors Affected and is kept for older consumers.
type EndpointResult struct {
	IP              string   `json:"ip"`
	Port            int      `json:"port"`
	Open            bool     `json:"open"`
	Scheme          string   `json:"scheme,omitempty"`
	Status          int      `json:"status,omitempty"`
	Server          string   `json:"server,omitempty"`
	Stack           string   `json:"stack,omitempty"`
	IIS             bool     `json:"iis"`
	ASPNETFramework bool     `json:"aspnet_framework"`
	ASPNETCore      bool     `json:"aspnet_core"`
	Markers         []string `json:"markers,omitempty"`
	Verdict         string   `json:"verdict"`
	Exposures       []string `json:"exposures,omitempty"`
	Confirmed       bool     `json:"confirmed"`
	// AssumedConfirmed is true when Confirmed comes from --assume-confirmed.
	// The headers alone do not prove the security update is missing.
	AssumedConfirmed bool `json:"assumed_confirmed,omitempty"`
	// Affected is true only for a host --poc reached with the verification
	// command or executed an operator command on. PocStatus is "verified",
	// "executed", or "failed" when it ran, and empty when it was not attempted.
	Affected     bool   `json:"affected,omitempty"`
	PocStatus    string `json:"poc,omitempty"`
	PocCommand   string `json:"poc_command,omitempty"`
	PocOutput    string `json:"poc_output,omitempty"`
	PocStderr    string `json:"poc_stderr,omitempty"`
	PocDetail    string `json:"poc_detail,omitempty"`
	ExploitProbe bool   `json:"exploit_probe"`
	Detail       string `json:"detail"`
}

// Counts summarizes a finished or interrupted scan.
type Counts struct {
	Open       int64 `json:"open"`
	HTTP       int64 `json:"http"`
	IIS        int64 `json:"iis"`
	Candidates int64 `json:"exposure_candidates"`
	CVE105519  int64 `json:"cve_2026_105519"`
	Confirmed  int64 `json:"confirmed"`
	// Affected counts hosts verified by the --poc check. It is omitted from
	// JSON while --poc is off.
	Affected int64 `json:"affected,omitempty"`
}

// Summary is the full scan result.
// FullResults is false when a prefix was walked and only exposure candidates were kept.
type Summary struct {
	Hosts         int64            `json:"hosts"`
	Ports         []int            `json:"ports"`
	Results       []EndpointResult `json:"results"`
	Counts        Counts           `json:"counts"`
	Dialed        int64            `json:"-"`
	Jobs          int64            `json:"-"`
	Fingerprinted int64            `json:"-"`
	FullResults   bool             `json:"-"`
	// AssumeConfirmed is true when exposure candidates were counted as
	// confirmed by --assume-confirmed for a test or lab run.
	AssumeConfirmed bool `json:"assume_confirmed"`
	// StateError reports that the progress file could not be saved. The scan
	// itself still finished; only the next resume would start over.
	StateError error `json:"-"`
	// Resumed is true when this run continued from saved progress.
	Resumed bool `json:"resumed,omitempty"`
	// Poc is true when --poc enable ran the verification or a command.
	Poc bool `json:"poc"`
	// PocCommand is the operator command, empty when the verification ran.
	PocCommand string `json:"poc_command,omitempty"`
}

// HostSetting overrides the scan defaults for one host: the port list chosen
// by a URL or host:port target and the name to send in the Host header and
// TLS SNI when the target came from a hostname.
type HostSetting struct {
	Ports []int
	Name  string
}

// Options controls one scan. Zero timeouts and concurrency are replaced
// with defaults.
type Options struct {
	Hosts          []netip.Addr
	Spans          []targets.Span
	HostSettings   map[netip.Addr]HostSetting
	Ports          []int
	ConnectTimeout time.Duration
	HTTPTimeout    time.Duration
	Concurrency    int
	// AssumeConfirmed counts every exposure candidate as confirmed. It is
	// meant for test and lab runs; the headers do not prove that the
	// security update is missing.
	AssumeConfirmed bool
	// Poc enables PoC checks. Off by default; the affected count exists only when set.
	Poc bool
	// Poc142748 enables the CVE-2026-142748 RCE verification.
	Poc142748 bool
	// Poc105519 enables the CVE-2026-105519 disclosure/preflight probe.
	Poc105519 bool
	// PocCommand replaces the fixed whoami verification command. It runs on
	// the same chain and needs an authorized target. Empty means whoami.
	PocCommand string
	// PocConfig holds the target assumptions: base path, traversal depth,
	// segment limit, landing list, and read-back retry.
	PocConfig poc.Config
	// Poc105519 holds CVE-2026-105519 probe options.
	Poc105519Config poc.Options105519
	// AuditLog appends JSON lines for PoC actions when set.
	AuditLog string
	// StateFile is the path of the resumable progress file. Empty disables
	// saving progress.
	StateFile string
	// Resume is the saved progress from an earlier interrupted run. It is
	// ignored when its signature or job count does not match this scan.
	Resume *Progress
	Status io.Writer
	// Live redraws one status line. When nil, Run creates a rewriter for Status.
	Live *style.Rewriter
}

type job struct {
	ip   netip.Addr
	port int
	// idx is the job index in scan order. A walked prefix sets it so the
	// resumable progress can mark completed jobs.
	idx int
}

// portsForHost returns the ports to scan on one host. A URL or host:port
// target overrides the default list for that host.
func portsForHost(opt Options, ip netip.Addr) []int {
	if hs, ok := opt.HostSettings[ip]; ok && len(hs.Ports) > 0 {
		return hs.Ports
	}
	return opt.Ports
}

// nameForHost returns the hostname to use in the Host header and TLS SNI.
func nameForHost(opt Options, ip netip.Addr) string {
	return opt.HostSettings[ip].Name
}

// effectivePorts is the sorted union of every port the scan will try, shown in
// the ports column. It differs from Options.Ports when URL targets add or
// replace ports.
func effectivePorts(opt Options) []int {
	seen := make(map[int]bool)
	any := false
	for _, sp := range opt.Spans {
		if sp.Count == 0 {
			continue
		}
		any = true
		for _, p := range opt.Ports {
			seen[p] = true
		}
	}
	for _, ip := range opt.Hosts {
		any = true
		for _, p := range portsForHost(opt, ip) {
			seen[p] = true
		}
	}
	if !any {
		return append([]int(nil), opt.Ports...)
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// Run dials every host and port and, as soon as a port accepts, fingerprints
// it on a separate worker pool. Connects do not wait for HTTP. Each index is
// written by only one worker. The summary is populated even when err is
// context.Canceled.
func Run(ctx context.Context, opt Options) (Summary, error) {
	if opt.ConnectTimeout <= 0 {
		opt.ConnectTimeout = 2 * time.Second
	}
	if opt.HTTPTimeout <= 0 {
		opt.HTTPTimeout = 5 * time.Second
	}
	if opt.Concurrency <= 0 {
		opt.Concurrency = 256
	}
	if opt.Status == nil {
		opt.Status = io.Discard
	}

	hostN := int64(len(opt.Hosts))
	for _, sp := range opt.Spans {
		hostN += int64(sp.Count)
	}
	summary := Summary{
		Hosts:           hostN,
		Ports:           effectivePorts(opt),
		AssumeConfirmed: opt.AssumeConfirmed,
		Poc:             opt.Poc,
		PocCommand:      strings.TrimSpace(opt.PocCommand),
	}
	if hostN == 0 || len(opt.Ports) == 0 {
		summary.FullResults = len(opt.Spans) == 0
		return summary, nil
	}
	if len(opt.Spans) > 0 {
		return runStream(ctx, opt, summary)
	}

	jobs := make([]job, 0, len(opt.Hosts)*len(opt.Ports))
	for _, ip := range opt.Hosts {
		for _, port := range portsForHost(opt, ip) {
			jobs = append(jobs, job{ip: ip, port: port})
		}
	}
	if len(jobs) == 0 {
		return summary, nil
	}

	results := make([]EndpointResult, len(jobs))
	var dialed, opened, fingerprinted atomic.Int64
	var httpN, iisN, candN, iisCVEN, confN, affN atomic.Int64
	tr := newTracker(opt, Signature(opt), true, hostN, opt.Ports, int64(len(jobs)), int64(len(jobs)), opt.Resume)
	tr.applyToFull(results, jobs)
	seedCounters(tr, &dialed, &opened, &fingerprinted, &httpN, &iisN, &candN, &iisCVEN, &confN, &affN)
	summary.Resumed = tr != nil && tr.completedCount() > 0
	rw := opt.Live
	if rw == nil {
		rw = style.NewRewriter(opt.Status)
	}
	paint := style.For(opt.Status)
	line := func() string {
		open := opened.Load()
		confirmed := confN.Load()
		return view.Line(paint, view.Snapshot{
			Hosts:           hostN,
			Ports:           summary.Ports,
			Dialed:          dialed.Load(),
			Total:           int64(len(jobs)),
			Open:            open,
			FingerprintDone: fingerprinted.Load(),
			FingerprintDue:  open,
			HTTP:            httpN.Load(),
			IIS:             iisN.Load(),
			Candidates:      candN.Load(),
			CVE105519:       iisCVEN.Load(),
			Confirmed:       confirmed,
			Affected:        affN.Load(),
			Poc:             opt.Poc,
		})
	}
	if rw.Terminal() {
		rw.Update(line())
	}
	stop := progress(ctx, rw, line)
	stopState := tr.startPeriodic()

	// Buffered so a connect worker never waits for an HTTP request.
	ready := make(chan int, len(jobs))
	var fpWG sync.WaitGroup
	for i := 0; i < workerCount(opt.Concurrency, len(jobs)); i++ {
		fpWG.Add(1)
		go func() {
			defer fpWG.Done()
			for idx := range ready {
				res := fingerprintOpen(ctx, jobs[idx], opt)
				results[idx] = res
				if res.Verdict == VerdictCancelled {
					continue
				}
				tally(res, &httpN, &iisN, &candN, &iisCVEN, &confN, &affN)
				fingerprinted.Add(1)
				tr.complete(idx, res, false)
			}
		}()
	}

	indexes := make(chan int)
	var connectWG sync.WaitGroup
	for i := 0; i < workerCount(opt.Concurrency, len(jobs)); i++ {
		connectWG.Add(1)
		go func() {
			defer connectWG.Done()
			for idx := range indexes {
				if tr.isDone(idx) {
					continue
				}
				res := dial(ctx, jobs[idx], opt.ConnectTimeout)
				dialed.Add(1)
				if !res.Open {
					results[idx] = res
					tr.complete(idx, res, false)
					continue
				}
				opened.Add(1)
				if ctx.Err() != nil {
					res.Verdict = VerdictCancelled
					res.Detail = "Scan cancelled before the HTTP fingerprint."
					results[idx] = res
					continue
				}
				ready <- idx
			}
		}()
	}
	for i := range jobs {
		indexes <- i
	}
	close(indexes)
	connectWG.Wait()
	close(ready)
	fpWG.Wait()
	stop()
	stopState()
	if saveErr := tr.save(); saveErr != nil {
		summary.StateError = saveErr
	}
	// A terminal keeps this line so the caller can overwrite it with the
	// finished summary. A pipe gets one line and no ticker.
	if !rw.Terminal() {
		rw.Finish(line())
	}

	summary.Results = results
	summary.Counts = count(results)
	summary.Dialed = dialed.Load()
	summary.Jobs = int64(len(jobs))
	summary.Fingerprinted = fingerprinted.Load()
	summary.FullResults = true
	return summary, ctx.Err()
}

// runStream walks large prefixes without storing every address or closed port.
// Exposure candidates are kept so Ctrl+C can list them.
func runStream(ctx context.Context, opt Options, summary Summary) (Summary, error) {
	jobN := streamJobCount(opt)
	var dialed, opened, fingerprinted atomic.Int64
	var httpN, iisN, candN, iisCVEN, confN, affN atomic.Int64
	tr := newTracker(opt, Signature(opt), false, summary.Hosts, opt.Ports, jobN, jobN, opt.Resume)
	seedCounters(tr, &dialed, &opened, &fingerprinted, &httpN, &iisN, &candN, &iisCVEN, &confN, &affN)
	summary.Resumed = tr != nil && tr.completedCount() > 0
	var mu sync.Mutex
	kept := tr.restoredResults()

	rw := opt.Live
	if rw == nil {
		rw = style.NewRewriter(opt.Status)
	}
	paint := style.For(opt.Status)
	line := func() string {
		open := opened.Load()
		confirmed := confN.Load()
		return view.Line(paint, view.Snapshot{
			Hosts:           summary.Hosts,
			Ports:           summary.Ports,
			Dialed:          dialed.Load(),
			Total:           jobN,
			Open:            open,
			FingerprintDone: fingerprinted.Load(),
			FingerprintDue:  open,
			HTTP:            httpN.Load(),
			IIS:             iisN.Load(),
			Candidates:      candN.Load(),
			CVE105519:       iisCVEN.Load(),
			Confirmed:       confirmed,
			Affected:        affN.Load(),
			Poc:             opt.Poc,
		})
	}
	if rw.Terminal() {
		rw.Update(line())
	}
	stop := progress(ctx, rw, line)
	stopState := tr.startPeriodic()

	workers := opt.Concurrency
	if workers < 1 {
		workers = 1
	}
	buf := workers * 2
	jobs := make(chan job, buf)
	ready := make(chan job, buf)

	var fpWG sync.WaitGroup
	for i := 0; i < workers; i++ {
		fpWG.Add(1)
		go func() {
			defer fpWG.Done()
			for j := range ready {
				res := fingerprintOpen(ctx, j, opt)
				if res.Verdict == VerdictCancelled {
					continue
				}
				tally(res, &httpN, &iisN, &candN, &iisCVEN, &confN, &affN)
				if len(res.Exposures) > 0 || res.Confirmed || res.ExploitProbe || res.Affected {
					mu.Lock()
					kept = append(kept, res)
					mu.Unlock()
				}
				fingerprinted.Add(1)
				tr.complete(j.idx, res, true)
			}
		}()
	}

	var connectWG sync.WaitGroup
	for i := 0; i < workers; i++ {
		connectWG.Add(1)
		go func() {
			defer connectWG.Done()
			for j := range jobs {
				if tr.isDone(j.idx) {
					continue
				}
				res := dial(ctx, j, opt.ConnectTimeout)
				dialed.Add(1)
				if !res.Open {
					tr.complete(j.idx, res, true)
					continue
				}
				opened.Add(1)
				if ctx.Err() != nil {
					continue
				}
				select {
				case ready <- j:
				case <-ctx.Done():
				}
			}
		}()
	}

	produce(ctx, opt, jobs)
	connectWG.Wait()
	close(ready)
	fpWG.Wait()
	stop()
	stopState()
	if saveErr := tr.save(); saveErr != nil {
		summary.StateError = saveErr
	}
	if !rw.Terminal() {
		rw.Finish(line())
	}

	summary.Results = kept
	summary.Counts = Counts{
		Open:       opened.Load(),
		HTTP:       httpN.Load(),
		IIS:        iisN.Load(),
		Candidates: candN.Load(),
		CVE105519:  iisCVEN.Load(),
		Confirmed:  confN.Load(),
		Affected:   affN.Load(),
	}
	summary.Dialed = dialed.Load()
	summary.Jobs = jobN
	summary.Fingerprinted = fingerprinted.Load()
	summary.FullResults = false
	return summary, ctx.Err()
}

// streamJobCount is the number of jobs produce will send.
func streamJobCount(opt Options) int64 {
	var n int64
	for _, sp := range opt.Spans {
		n += int64(sp.Count) * int64(len(opt.Ports))
	}
	for _, ip := range opt.Hosts {
		n += int64(len(portsForHost(opt, ip)))
	}
	return n
}

func produce(ctx context.Context, opt Options, out chan<- job) {
	defer close(out)
	idx := 0
	sendHost := func(ip netip.Addr, ports []int) bool {
		for _, port := range ports {
			select {
			case <-ctx.Done():
				return false
			case out <- job{ip: ip, port: port, idx: idx}:
				idx++
			}
		}
		return true
	}
	for _, sp := range opt.Spans {
		stopped := false
		sp.Each(func(ip netip.Addr) bool {
			if !sendHost(ip, opt.Ports) {
				stopped = true
				return false
			}
			return true
		})
		if stopped {
			return
		}
	}
	for _, ip := range opt.Hosts {
		if !sendHost(ip, portsForHost(opt, ip)) {
			return
		}
	}
}

func dial(ctx context.Context, j job, timeout time.Duration) EndpointResult {
	res := baseResult(j)
	if ctx.Err() != nil {
		res.Verdict = VerdictCancelled
		res.Detail = "Scan cancelled before the TCP connect."
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(j.ip.String(), strconv.Itoa(j.port)))
	if err != nil {
		if ctx.Err() == context.Canceled {
			res.Verdict = VerdictCancelled
			res.Detail = "Scan cancelled during the TCP connect."
			return res
		}
		res.Verdict = VerdictClosed
		res.Detail = "TCP connect failed (closed or filtered)."
		return res
	}
	_ = conn.Close()
	res.Open = true
	res.Verdict = VerdictNoHTTP
	res.Detail = "TCP port is open. HTTP fingerprint has not run yet."
	return res
}

func fingerprintOpen(ctx context.Context, j job, opt Options) EndpointResult {
	res := baseResult(j)
	res.Open = true
	if ctx.Err() != nil {
		res.Verdict = VerdictCancelled
		res.Detail = "Scan cancelled before the HTTP fingerprint."
		return res
	}
	serverName := nameForHost(opt, j.ip)
	got, err := fetch(ctx, j.ip, j.port, serverName, opt.ConnectTimeout, opt.HTTPTimeout)
	if err != nil {
		if ctx.Err() != nil {
			res.Verdict = VerdictCancelled
			res.Detail = "Scan cancelled during the HTTP fingerprint."
			return res
		}
		res.Verdict = VerdictNoHTTP
		res.Detail = "Port is open but did not return an HTTP or HTTPS response."
		return res
	}

	assessed := fingerprint.Assess(got.Header)
	res.Scheme = got.Scheme
	res.Status = got.Status
	res.Server = assessed.Server
	res.Stack = assessed.Label()
	res.IIS = assessed.IIS
	res.ASPNETFramework = assessed.ASPNETFramework
	res.ASPNETCore = assessed.ASPNETCore
	res.Markers = assessed.Markers
	res.Verdict = assessed.Verdict
	res.Exposures = assessed.Exposures
	res.Detail = assessed.Detail
	applyAssumption(&res, opt.AssumeConfirmed, assessed.DetailFor(true))
	applyPoc(ctx, &res, opt, assessed, serverName)
	return res
}

// applyPoc runs the opt-in PoC check and only then marks the endpoint
// affected. A failed or skipped verification leaves Affected false, so the
// affected list is never filled by header evidence alone.
//
// CVE-2026-142748 (IIS + ASP.NET Framework) uses the RCE chain verification.
// CVE-2026-105519 (IIS) uses the protected-source disclosure probe. When both
// exposures apply, 142748 is tried first and 105519 is attempted automatically
// if 142748 does not confirm the host.
func applyPoc(ctx context.Context, res *EndpointResult, opt Options, assessed fingerprint.Assessment, serverName string) {
	if !opt.Poc || !res.IIS || res.Scheme == "" {
		return
	}
	poc142748 := opt.Poc142748
	poc105519 := opt.Poc105519
	// Backward compat: old callers only set Poc.
	if opt.Poc && !opt.Poc142748 && !opt.Poc105519 {
		poc142748 = true
		poc105519 = true
	}

	if res.ASPNETFramework && poc142748 {
		applyPoc142748(ctx, res, opt, assessed, serverName)
		if res.Affected || !poc105519 || !hasExposure(*res, fingerprint.CVEIISPath) {
			return
		}
		// Keep 142748 diagnostics, but still try the 105519 disclosure probe
		// automatically so a 105519 finding is not left untested.
		prevCommand := res.PocCommand
		prevStatus := res.PocStatus
		prevDetail := res.PocDetail
		prevOutput := res.PocOutput
		prevStderr := res.PocStderr
		applyPoc105519(ctx, res, opt, assessed, serverName)
		if !res.Affected {
			res.PocCommand = prevCommand
			res.PocStatus = prevStatus
			res.PocOutput = prevOutput
			res.PocStderr = prevStderr
			res.PocDetail = joinPocDetails(prevDetail, "CVE-2026-105519: "+res.PocDetail)
		} else {
			res.PocDetail = joinPocDetails("CVE-2026-142748: "+prevDetail, "CVE-2026-105519: "+res.PocDetail)
		}
		return
	}

	if poc105519 && hasExposure(*res, fingerprint.CVEIISPath) {
		applyPoc105519(ctx, res, opt, assessed, serverName)
	}
}

func joinPocDetails(parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, p)
	}
	return strings.Join(out, " | ")
}

func applyPoc142748(ctx context.Context, res *EndpointResult, opt Options, assessed fingerprint.Assessment, serverName string) {
	res.ExploitProbe = true
	site := poc.Site{Scheme: res.Scheme, Host: res.IP, Port: res.Port, Name: serverName}
	command := strings.TrimSpace(opt.PocCommand)
	verifying := command == ""
	if verifying {
		command = poc.VerifyCommand
	}

	res.PocCommand = command
	res.PocStatus = "failed"
	if verifying {
		result := poc.Verify(ctx, site, opt.PocConfig, opt.HTTPTimeout)
		res.PocDetail = result.Reason
		if result.Verified {
			res.PocStatus = "verified"
			res.PocOutput = result.Stdout
			res.Affected = true
			res.Detail = assessed.DetailWithConclusion(
				"The --poc check ran whoami on this host and received " + result.Stdout +
					", so code execution is confirmed on this host. That still does not show which updates are installed.")
		}
		writeAudit(opt.AuditLog, auditRecord{Target: net.JoinHostPort(res.IP, strconv.Itoa(res.Port)), CVE: fingerprint.CVEFramework, Action: res.PocCommand, Status: res.PocStatus, Detail: res.PocDetail})
		return
	}

	result := poc.Run(ctx, site, opt.PocConfig, command, opt.HTTPTimeout)
	res.PocDetail = result.Reason
	if result.Executed {
		res.PocStatus = "executed"
		res.PocOutput = result.Stdout
		res.PocStderr = result.Stderr
		res.Affected = true
		res.Detail = assessed.DetailWithConclusion(
			"The --poc check ran the requested command on this host and read the output back, so code execution is confirmed on this host. That still does not show which updates are installed.")
	}
	writeAudit(opt.AuditLog, auditRecord{Target: net.JoinHostPort(res.IP, strconv.Itoa(res.Port)), CVE: fingerprint.CVEFramework, Action: res.PocCommand, Status: res.PocStatus, Detail: res.PocDetail})
}

func applyPoc105519(ctx context.Context, res *EndpointResult, opt Options, assessed fingerprint.Assessment, serverName string) {
	res.ExploitProbe = true
	site := poc.Site{Scheme: res.Scheme, Host: res.IP, Port: res.Port, Name: serverName}
	cfg := opt.Poc105519Config
	if len(cfg.Files) == 0 {
		cfg.Files = []string{poc.Default105519File}
	}
	res.PocCommand = "CVE-2026-105519 disclosure probe (" + strings.Join(cfg.Files, ",") + ")"
	res.PocStatus = "failed"

	result := poc.Verify105519WithOptions(ctx, site, opt.HTTPTimeout, cfg)
	res.PocDetail = result.Detail
	if result.Verified || result.PreflightPassed || result.RCEDelivered {
		res.PocStatus = "verified"
		res.Affected = true
		if result.Evidence.BodySHA256 != "" {
			res.PocOutput = result.Evidence.File + " disclosed (sha256=" + result.Evidence.BodySHA256 + ")"
		} else {
			res.PocOutput = result.Detail
		}
		detail := "The --poc check used the CVE-2026-105519 path-equivalence request and confirmed source disclosure (" + result.Detail + ")."
		if result.PreflightPassed {
			detail += " Legacy ViewState MAC preflight passed (safe check, no gadget payload required)."
		}
		if result.RCEDelivered {
			detail += " A signed ViewState payload was delivered; command execution is unconfirmed until the side effect is observed."
		}
		detail += " That still does not show which Windows update is installed."
		res.Detail = assessed.DetailWithConclusion(detail)
	}
	writeAudit(opt.AuditLog, auditRecord{Target: net.JoinHostPort(res.IP, strconv.Itoa(res.Port)), CVE: fingerprint.CVEIISPath, Action: res.PocCommand, Status: res.PocStatus, Detail: res.PocDetail, Evidence: result.Evidence})
}

// applyAssumption marks a header exposure as confirmed for test and lab runs.
// The detail said the host is not confirmed, so it is replaced by the wording
// that names --assume-confirmed as the source of the confirmation.
func applyAssumption(res *EndpointResult, assumeConfirmed bool, assumedDetail string) {
	if !assumeConfirmed || len(res.Exposures) == 0 {
		return
	}
	res.Confirmed = true
	res.AssumedConfirmed = true
	res.Detail = assumedDetail
}

func baseResult(j job) EndpointResult {
	return EndpointResult{
		IP:           j.ip.String(),
		Port:         j.port,
		Confirmed:    false,
		ExploitProbe: false,
	}
}

func count(results []EndpointResult) Counts {
	var c Counts
	for _, res := range results {
		if res.Confirmed {
			c.Confirmed++
		}
		if res.Affected {
			c.Affected++
		}
		if res.Open {
			c.Open++
		}
		if res.Scheme != "" {
			c.HTTP++
		}
		if res.IIS {
			c.IIS++
		}
		if hasExposure(res, fingerprint.CVEFramework) {
			c.Candidates++
		}
		if hasExposure(res, fingerprint.CVEIISPath) {
			c.CVE105519++
		}
	}
	return c
}

func hasExposure(res EndpointResult, id string) bool {
	for _, cve := range res.Exposures {
		if cve == id {
			return true
		}
	}
	return false
}

func workerCount(concurrency, jobs int) int {
	if concurrency < 1 {
		concurrency = 1
	}
	if jobs < 1 {
		return 1
	}
	if concurrency > jobs {
		return jobs
	}
	return concurrency
}

func tally(res EndpointResult, httpN, iisN, candN, iisCVEN, confN, affN *atomic.Int64) {
	if res.Scheme != "" {
		httpN.Add(1)
	}
	if res.IIS {
		iisN.Add(1)
	}
	if hasExposure(res, fingerprint.CVEFramework) {
		candN.Add(1)
	}
	if hasExposure(res, fingerprint.CVEIISPath) {
		iisCVEN.Add(1)
	}
	if res.Confirmed {
		confN.Add(1)
	}
	if res.Affected {
		affN.Add(1)
	}
}

func progress(ctx context.Context, rw *style.Rewriter, line func() string) func() {
	if rw == nil || !rw.Terminal() {
		return func() {}
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				rw.Update(line())
			}
		}
	}()
	return func() {
		close(stop)
		wg.Wait()
	}
}

// seedCounters starts the progress line from the completed jobs of an earlier
// run so a resumed scan shows the totals so far instead of zero.
func seedCounters(tr *progressTracker, dialed, opened, fingerprinted, httpN, iisN, candN, iisCVEN, confN, affN *atomic.Int64) {
	if tr == nil {
		return
	}
	counts := tr.countsSnapshot()
	dialed.Store(tr.completedCount())
	opened.Store(counts.Open)
	fingerprinted.Store(counts.Open)
	httpN.Store(counts.HTTP)
	iisN.Store(counts.IIS)
	candN.Store(counts.Candidates)
	iisCVEN.Store(counts.CVE105519)
	confN.Store(counts.Confirmed)
	affN.Store(counts.Affected)
}

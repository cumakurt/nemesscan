package scan

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"nemesscan/internal/fingerprint"
)

const (
	// progressVersion guards the saved file format. A file from another format
	// is ignored instead of being misread.
	progressVersion = 1
	// progressInterval is how often a running scan writes its progress.
	progressInterval = 2 * time.Second
)

// Progress is the saved state of an unfinished scan. It lets the next run skip
// the jobs that already finished instead of starting over.
type Progress struct {
	Version   int       `json:"version"`
	Signature string    `json:"signature"`
	SavedAt   time.Time `json:"saved_at"`
	Hosts     int64     `json:"hosts"`
	Ports     []int     `json:"ports"`
	Jobs      int64     `json:"jobs"`
	// FullResults is true for an in-memory scan; false for a walked prefix.
	FullResults bool `json:"full_results"`
	// Done is a base64 bitset with one bit per job index in scan order.
	Done string `json:"done"`
	// Results keeps the finished results that the report needs: every
	// non-closed endpoint for a full scan, and the detections for a walked
	// prefix. Completed closed endpoints are rebuilt from the job list.
	Results []SavedResult `json:"results,omitempty"`
	// Counts covers only completed jobs.
	Counts          Counts `json:"counts"`
	AssumeConfirmed bool   `json:"assume_confirmed"`
	Poc             bool   `json:"poc"`
	PocCommand      string `json:"poc_command,omitempty"`
}

// SavedResult is one finished endpoint indexed in scan order.
type SavedResult struct {
	Index  int            `json:"index"`
	Result EndpointResult `json:"result"`
}

// DoneCount is the number of jobs the saved state has completed.
func (p *Progress) DoneCount() int {
	if p == nil {
		return 0
	}
	bits, err := base64.RawStdEncoding.DecodeString(p.Done)
	if err != nil {
		return 0
	}
	n := 0
	for _, b := range bits {
		for ; b != 0; b &= b - 1 {
			n++
		}
	}
	return n
}

// Signature hashes the scan shape and the options that change what a job
// produces. Timeouts and concurrency are left out on purpose: changing them
// must not throw away progress. Two invocations with the same shape share one
// progress file.
func Signature(opt Options) string {
	h := sha256.New()
	write := func(format string, args ...any) {
		fmt.Fprintf(h, format, args...)
	}
	write("nemesscan-progress-v%d\n", progressVersion)
	write("hosts=%d\n", len(opt.Hosts))
	for _, addr := range opt.Hosts {
		write("h=%s\n", addr.String())
	}
	for _, sp := range opt.Spans {
		write("s=%s/%d\n", sp.First.String(), sp.Count)
	}
	write("ports=")
	for _, port := range opt.Ports {
		write("%d,", port)
	}
	write("\nassume=%t\npoc=%t\ncmd=%q\n", opt.AssumeConfirmed, opt.Poc, strings.TrimSpace(opt.PocCommand))
	if len(opt.HostSettings) > 0 {
		overrides := make([]netip.Addr, 0, len(opt.HostSettings))
		for addr := range opt.HostSettings {
			overrides = append(overrides, addr)
		}
		slices.SortFunc(overrides, func(a, b netip.Addr) int { return a.Compare(b) })
		for _, addr := range overrides {
			hs := opt.HostSettings[addr]
			write("override=%s|name=%s|ports=", addr.String(), hs.Name)
			for _, port := range hs.Ports {
				write("%d,", port)
			}
			write("\n")
		}
	}
	cfg := opt.PocConfig
	write("base=%q\ndots=%d\nmax=%d\n", cfg.BasePath, cfg.Dots, cfg.MaxSegment)
	for _, candidate := range cfg.Candidates {
		write("cand=%s\n", candidate)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// StatePath is the progress file for one signature in dir.
func StatePath(dir, signature string) string {
	if dir == "" {
		dir = "."
	}
	return filepath.Join(dir, ".nemesscan-state-"+signature+".json")
}

// LoadProgress reads a saved state. A missing file returns nil, nil.
func LoadProgress(path string) (*Progress, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read saved progress: %w", err)
	}
	var p Progress
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("parse saved progress: %w", err)
	}
	if p.Version != progressVersion {
		return nil, fmt.Errorf("saved progress version %d is not supported", p.Version)
	}
	if p.Signature == "" || p.Jobs <= 0 {
		return nil, fmt.Errorf("saved progress is incomplete")
	}
	bits, err := decodeBits(p.Done, int(p.Jobs))
	if err != nil {
		return nil, err
	}
	for _, saved := range p.Results {
		if saved.Index < 0 || int64(saved.Index) >= p.Jobs {
			return nil, fmt.Errorf("saved result index %d is outside %d jobs", saved.Index, p.Jobs)
		}
	}
	_ = bits
	return &p, nil
}

// RemoveProgress deletes a saved state. A missing file is not an error.
func RemoveProgress(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove saved progress: %w", err)
	}
	return nil
}

func saveProgress(path string, p Progress) error {
	if path == "" {
		return nil
	}
	p.Version = progressVersion
	p.SavedAt = time.Now().UTC()
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".nemesscan-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary progress: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	enc := json.NewEncoder(f)
	if err := enc.Encode(&p); err != nil {
		f.Close()
		return fmt.Errorf("write progress: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write progress: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("publish progress: %w", err)
	}
	return nil
}

func decodeBits(text string, jobs int) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("decode done bitset: %w", err)
	}
	need := (jobs + 7) / 8
	if len(raw) != need {
		return nil, fmt.Errorf("done bitset is %d bytes, want %d", len(raw), need)
	}
	return raw, nil
}

func bitGet(bits []byte, index int) bool {
	byteIndex := index / 8
	if byteIndex < 0 || byteIndex >= len(bits) {
		return false
	}
	return bits[byteIndex]&(1<<uint(index%8)) != 0
}

func bitSet(bits []byte, index int) {
	byteIndex := index / 8
	if byteIndex < 0 || byteIndex >= len(bits) {
		return
	}
	bits[byteIndex] |= 1 << uint(index%8)
}

func bitCount(bits []byte) int64 {
	var n int64
	for _, b := range bits {
		for ; b != 0; b &= b - 1 {
			n++
		}
	}
	return n
}

// progressTracker collects completed jobs for the saved state and the progress
// line. Every method that changes state is safe for concurrent use.
type progressTracker struct {
	mu        sync.Mutex
	path      string
	signature string
	hosts     int64
	ports     []int
	jobs      int64
	full      bool
	done      []byte
	results   map[int]EndpointResult
	counts    Counts
}

func newTracker(opt Options, signature string, full bool, hosts int64, ports []int, jobs int64, expectedJobs int64, resumed *Progress) *progressTracker {
	t := &progressTracker{
		path:      opt.StateFile,
		signature: signature,
		hosts:     hosts,
		ports:     append([]int(nil), ports...),
		jobs:      jobs,
		full:      full,
		done:      make([]byte, (int(jobs)+7)/8),
		results:   make(map[int]EndpointResult),
	}
	if opt.StateFile == "" && resumed == nil {
		return nil
	}
	if resumed != nil && resumed.Signature == signature && resumed.Jobs == jobs {
		if bits, err := decodeBits(resumed.Done, int(jobs)); err == nil {
			copy(t.done, bits)
			for _, saved := range resumed.Results {
				if saved.Index >= 0 && int64(saved.Index) < jobs {
					t.results[saved.Index] = saved.Result
				}
			}
			t.counts = resumed.Counts
		}
	}
	return t
}

func (t *progressTracker) isDone(index int) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return bitGet(t.done, index)
}

// completedCount is the number of completed jobs, used to seed the progress
// line after a resume.
func (t *progressTracker) completedCount() int64 {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return bitCount(t.done)
}

// complete records one finished job. keepOnly stores only detections, which is
// what a walked prefix keeps; a full scan stores every non-closed endpoint.
func (t *progressTracker) complete(index int, res EndpointResult, keepOnly bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if bitGet(t.done, index) {
		return
	}
	bitSet(t.done, index)
	addCounts(&t.counts, res)
	if keepOnly {
		if len(res.Exposures) > 0 || res.Confirmed || res.ExploitProbe || res.Affected {
			t.results[index] = res
		}
		return
	}
	if res.Open {
		t.results[index] = res
	}
}

// applyToFull fills the already-completed slots of a full result slice.
func (t *progressTracker) applyToFull(results []EndpointResult, jobs []job) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for index := range jobs {
		if !bitGet(t.done, index) {
			continue
		}
		if res, ok := t.results[index]; ok {
			results[index] = res
			continue
		}
		results[index] = closedResult(jobs[index])
	}
}

// countsSnapshot returns the counts of completed jobs.
func (t *progressTracker) countsSnapshot() Counts {
	if t == nil {
		return Counts{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.counts
}

// restoredResults returns the saved results in job order.
func (t *progressTracker) restoredResults() []EndpointResult {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	indices := make([]int, 0, len(t.results))
	for index := range t.results {
		indices = append(indices, index)
	}
	slices.Sort(indices)
	out := make([]EndpointResult, len(indices))
	for i, index := range indices {
		out[i] = t.results[index]
	}
	return out
}

func (t *progressTracker) snapshot() Progress {
	t.mu.Lock()
	defer t.mu.Unlock()
	done := base64.RawStdEncoding.EncodeToString(t.done)
	indices := make([]int, 0, len(t.results))
	for index := range t.results {
		indices = append(indices, index)
	}
	slices.Sort(indices)
	saved := make([]SavedResult, len(indices))
	for i, index := range indices {
		saved[i] = SavedResult{Index: index, Result: t.results[index]}
	}
	return Progress{
		Version:     progressVersion,
		Signature:   t.signature,
		Hosts:       t.hosts,
		Ports:       append([]int(nil), t.ports...),
		Jobs:        t.jobs,
		FullResults: t.full,
		Done:        done,
		Results:     saved,
		Counts:      t.counts,
	}
}

func (t *progressTracker) save() error {
	if t == nil || t.path == "" {
		return nil
	}
	return saveProgress(t.path, t.snapshot())
}

// stopPeriodic writes the state every few seconds until stop is called.
func (t *progressTracker) startPeriodic() func() {
	if t == nil || t.path == "" {
		return func() {}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(progressInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = t.save()
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

func addCounts(c *Counts, res EndpointResult) {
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
	if res.Confirmed {
		c.Confirmed++
	}
	if res.Affected {
		c.Affected++
	}
}

func closedResult(j job) EndpointResult {
	res := baseResult(j)
	res.Verdict = VerdictClosed
	res.Detail = "TCP connect failed (closed or filtered)."
	return res
}

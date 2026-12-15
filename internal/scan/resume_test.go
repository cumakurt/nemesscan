package scan

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nemesscan/internal/fingerprint"
	"nemesscan/internal/targets"
)

func countingServe(t *testing.T, header map[string]string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		hits.Add(1)
		for name, value := range header {
			w.Header().Set(name, value)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func iisHeaders() map[string]string {
	return map[string]string{
		"Server":           "Microsoft-IIS/10.0",
		"X-AspNet-Version": "4.0.30319",
		"X-Powered-By":     "ASP.NET",
	}
}

func nginxHeaders() map[string]string {
	return map[string]string{"Server": "nginx/1.27.0"}
}

func TestFullScanResumeSkipsCompletedJobs(t *testing.T) {
	iis, iisHits := countingServe(t, iisHeaders())
	nginx, nginxHits := countingServe(t, nginxHeaders())
	dir := t.TempDir()
	opt := Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          []int{portOf(t, iis.URL), portOf(t, nginx.URL), closedPort(t)},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    2,
	}
	opt.StateFile = StatePath(dir, Signature(opt))

	first, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	firstIIS, firstNginx := iisHits.Load(), nginxHits.Load()
	if firstIIS != 1 || firstNginx != 1 {
		t.Fatalf("first run hits: iis=%d nginx=%d", firstIIS, firstNginx)
	}
	if first.Resumed {
		t.Fatal("a fresh run must not be marked resumable")
	}
	if first.StateError != nil {
		t.Fatalf("state error: %v", first.StateError)
	}

	saved, err := LoadProgress(opt.StateFile)
	if err != nil || saved == nil {
		t.Fatalf("load saved progress: %v", err)
	}
	if saved.DoneCount() != 3 || saved.Jobs != 3 || saved.Signature != Signature(opt) {
		t.Fatalf("saved progress: done=%d jobs=%d sig=%s", saved.DoneCount(), saved.Jobs, saved.Signature)
	}

	opt.Resume = saved
	second, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Resumed {
		t.Fatal("second run was not marked as resumed")
	}
	if iisHits.Load() != firstIIS || nginxHits.Load() != firstNginx {
		t.Fatalf("completed jobs were contacted again: iis=%d nginx=%d", iisHits.Load(), nginxHits.Load())
	}
	if second.Counts != first.Counts {
		t.Fatalf("counts changed on resume: %+v vs %+v", second.Counts, first.Counts)
	}
	if len(second.Results) != len(first.Results) || !reflect.DeepEqual(second.Results, first.Results) {
		t.Fatalf("results changed on resume:\nfirst:  %+v\nsecond: %+v", first.Results, second.Results)
	}
	if second.Jobs != first.Jobs || second.Dialed != first.Dialed || second.Fingerprinted != first.Fingerprinted {
		t.Fatalf("progress changed on resume: first=%+v second=%+v", first, second)
	}
	if !second.FullResults {
		t.Fatal("a full scan must keep FullResults")
	}
}

func TestFullScanResumeContinuesRemainingJobs(t *testing.T) {
	iis, iisHits := countingServe(t, iisHeaders())
	nginx, nginxHits := countingServe(t, nginxHeaders())
	dir := t.TempDir()
	ports := []int{portOf(t, iis.URL), portOf(t, nginx.URL), closedPort(t)}
	opt := Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          ports,
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    2,
	}
	opt.StateFile = StatePath(dir, Signature(opt))

	// Baseline result for job 0 so the saved state carries a real detection.
	baseline, err := Run(context.Background(), Options{
		Hosts:          opt.Hosts,
		Ports:          ports,
		ConnectTimeout: opt.ConnectTimeout,
		HTTPTimeout:    opt.HTTPTimeout,
		Concurrency:    opt.Concurrency,
	})
	if err != nil {
		t.Fatal(err)
	}
	if baseline.Results[0].Verdict != fingerprint.VerdictCandidate {
		t.Fatalf("job 0 should be the IIS port: %+v", baseline.Results[0])
	}

	done := make([]byte, 1)
	bitSet(done, 0)
	var counts Counts
	addCounts(&counts, baseline.Results[0])
	saved := Progress{
		Signature:       Signature(opt),
		Hosts:           1,
		Ports:           ports,
		Jobs:            3,
		FullResults:     true,
		Done:            base64.RawStdEncoding.EncodeToString(done),
		Results:         []SavedResult{{Index: 0, Result: baseline.Results[0]}},
		Counts:          counts,
		AssumeConfirmed: opt.AssumeConfirmed,
		Poc:             opt.Poc,
	}
	if err := saveProgress(opt.StateFile, saved); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadProgress(opt.StateFile)
	if err != nil || loaded == nil {
		t.Fatalf("load: %v", err)
	}
	opt.Resume = loaded
	if err := RemoveProgress(opt.StateFile); err != nil {
		t.Fatal(err)
	}

	// Only the nginx and closed ports remain; the IIS port must not be contacted.
	iisBefore := iisHits.Load()
	nginxBefore := nginxHits.Load()
	resumed, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if !resumed.Resumed {
		t.Fatal("resumed run was not marked")
	}
	if iisHits.Load() != iisBefore {
		t.Fatalf("saved IIS job was contacted again: %d -> %d", iisBefore, iisHits.Load())
	}
	if nginxHits.Load() != nginxBefore+1 {
		t.Fatalf("remaining nginx job did not run exactly once: %d -> %d", nginxBefore, nginxHits.Load())
	}
	if resumed.Counts != baseline.Counts {
		t.Fatalf("counts: %+v want %+v", resumed.Counts, baseline.Counts)
	}
	if len(resumed.Results) != 3 || !reflect.DeepEqual(resumed.Results, baseline.Results) {
		t.Fatalf("results:\n got %+v\nwant %+v", resumed.Results, baseline.Results)
	}
}

func TestStreamResumeSkipsCompletedJobs(t *testing.T) {
	iis, iisHits := countingServe(t, iisHeaders())
	dir := t.TempDir()
	opt := Options{
		Spans:          []targets.Span{{First: netip.MustParseAddr("127.0.0.1"), Count: 1}},
		Ports:          []int{portOf(t, iis.URL), closedPort(t)},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    2,
	}
	opt.StateFile = StatePath(dir, Signature(opt))

	first, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if first.FullResults || first.Counts.Candidates != 1 || len(first.Results) != 1 {
		t.Fatalf("first stream run: %+v", first)
	}
	hits := iisHits.Load()
	saved, err := LoadProgress(opt.StateFile)
	if err != nil || saved == nil || saved.DoneCount() != 2 {
		t.Fatalf("saved stream progress: %+v err=%v", saved, err)
	}
	opt.Resume = saved
	second, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Resumed || iisHits.Load() != hits {
		t.Fatalf("resumed stream contacted completed jobs: resumed=%v hits=%d want %d", second.Resumed, iisHits.Load(), hits)
	}
	if second.Counts != first.Counts || len(second.Results) != 1 || !reflect.DeepEqual(second.Results, first.Results) {
		t.Fatalf("stream resume changed the result: first=%+v second=%+v", first, second)
	}
}

func TestCancelSavesProgressForResume(t *testing.T) {
	started := make(chan struct{})
	iis := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.WriteHeader(http.StatusOK)
		close(started)
	}))
	t.Cleanup(iis.Close)
	_, holdPort := listenHold(t)
	dir := t.TempDir()
	opt := Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          []int{portOf(t, iis.URL), holdPort},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    5 * time.Second,
		Concurrency:    2,
	}
	opt.StateFile = StatePath(dir, Signature(opt))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-started:
			time.Sleep(100 * time.Millisecond)
		case <-time.After(3 * time.Second):
		}
		cancel()
	}()
	summary, err := Run(ctx, opt)
	if err == nil {
		t.Fatal("expected a cancellation error")
	}
	if summary.StateError != nil {
		t.Fatalf("state error: %v", summary.StateError)
	}
	saved, loadErr := LoadProgress(opt.StateFile)
	if loadErr != nil || saved == nil {
		t.Fatalf("cancelled run must leave resumable progress: %v", loadErr)
	}
	if saved.DoneCount() == 0 {
		t.Fatalf("saved progress has no completed jobs: %+v", saved)
	}
	if int64(saved.DoneCount()) >= saved.Jobs {
		t.Fatalf("cancelled run should not look complete: done=%d jobs=%d", saved.DoneCount(), saved.Jobs)
	}
}

func TestSignatureCoversShapeAndResultOptions(t *testing.T) {
	base := Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          []int{80, 443},
		ConnectTimeout: 2 * time.Second,
		HTTPTimeout:    5 * time.Second,
		Concurrency:    256,
	}
	tuned := base
	tuned.ConnectTimeout = 500 * time.Millisecond
	tuned.HTTPTimeout = time.Second
	tuned.Concurrency = 8
	if Signature(base) != Signature(tuned) {
		t.Fatal("timeouts and concurrency must not change the signature")
	}

	variants := map[string]func(*Options){
		"ports":            func(o *Options) { o.Ports = []int{80} },
		"targets":          func(o *Options) { o.Hosts = []netip.Addr{netip.MustParseAddr("127.0.0.2")} },
		"assume-confirmed": func(o *Options) { o.AssumeConfirmed = true },
		"poc":              func(o *Options) { o.Poc = true },
		"cmd":              func(o *Options) { o.Poc = true; o.PocCommand = "whoami" },
		"poc-base":         func(o *Options) { o.PocConfig.BasePath = "/owa/auth" },
		"poc-dots":         func(o *Options) { o.PocConfig.Dots = 12 },
		"poc-segment":      func(o *Options) { o.PocConfig.MaxSegment = 1024 },
		"poc-candidates":   func(o *Options) { o.PocConfig.Candidates = []string{"candidate-a"} },
		"host-ports": func(o *Options) {
			o.HostSettings = map[netip.Addr]HostSetting{netip.MustParseAddr("127.0.0.1"): {Ports: []int{80}, Name: "example.com"}}
		},
	}
	for name, change := range variants {
		changed := base
		change(&changed)
		if Signature(changed) == Signature(base) {
			t.Errorf("%s did not change the signature", name)
		}
	}

	path := StatePath("/tmp", Signature(base))
	if !strings.HasPrefix(filepath.Base(path), ".nemesscan-state-") || !strings.HasSuffix(path, ".json") {
		t.Fatalf("state path: %s", path)
	}
}

func TestLoadProgressRejectsBadState(t *testing.T) {
	dir := t.TempDir()
	missing, err := LoadProgress(filepath.Join(dir, "missing.json"))
	if err != nil || missing != nil {
		t.Fatalf("missing file: %+v %v", missing, err)
	}
	if err := RemoveProgress(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatalf("remove missing: %v", err)
	}

	good := Progress{
		Signature: "abc",
		Jobs:      4,
		Done:      base64.RawStdEncoding.EncodeToString([]byte{0}),
	}
	cases := map[string]func(*Progress){
		"version":    func(p *Progress) { p.Version = 99 },
		"signature":  func(p *Progress) { p.Signature = "" },
		"jobs":       func(p *Progress) { p.Jobs = 0 },
		"base64":     func(p *Progress) { p.Done = "!!!" },
		"bit length": func(p *Progress) { p.Done = base64.RawStdEncoding.EncodeToString([]byte{0, 0}) },
		"index":      func(p *Progress) { p.Results = []SavedResult{{Index: 4}} },
	}
	for name, corrupt := range cases {
		p := good
		p.Version = progressVersion
		corrupt(&p)
		body, err := json.Marshal(&p)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadProgress(path); err == nil {
			t.Errorf("%s: corrupt progress was accepted", name)
		}
	}
}

// A saved state cut from one scan must not be mixed into another shape.
func TestResumeIgnoresMismatchedState(t *testing.T) {
	iis, iisHits := countingServe(t, iisHeaders())
	dir := t.TempDir()
	opt := Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          []int{portOf(t, iis.URL)},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    1,
	}
	opt.StateFile = StatePath(dir, Signature(opt))
	stale := &Progress{
		Signature: "0000000000000000",
		Jobs:      1,
		Done:      base64.RawStdEncoding.EncodeToString([]byte{1}),
	}
	opt.Resume = stale
	summary, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Resumed {
		t.Fatal("mismatched state must be ignored")
	}
	if iisHits.Load() != 1 || summary.Counts.Candidates != 1 {
		t.Fatalf("mismatched resume skipped the job: hits=%d counts=%+v", iisHits.Load(), summary.Counts)
	}
}

package scan

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nemesscan/internal/fingerprint"
	"nemesscan/internal/poc"
	"nemesscan/internal/targets"
)

func TestRunClassifiesLocalServices(t *testing.T) {
	iis := serve(t, func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.WriteHeader(http.StatusOK)
	})
	nginx := serve(t, func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "nginx/1.27.0")
		w.WriteHeader(http.StatusOK)
	})
	var redirectRoot atomic.Int32
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		if r.URL.Path != "/" {
			t.Errorf("followed a redirect to %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		redirectRoot.Add(1)
		w.Header().Set("Server", "Microsoft-IIS/8.5")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	t.Cleanup(redirect.Close)

	raw, rawPort := listenRaw(t)
	defer raw.Close()
	closedPort := closedPort(t)

	var status bytes.Buffer
	summary, err := Run(context.Background(), Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          []int{portOf(t, iis.URL), portOf(t, nginx.URL), portOf(t, redirect.URL), rawPort, closedPort},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    4,
		Status:         &status,
	})
	progressText := status.String()
	if !strings.Contains(progressText, "connect ") || !strings.Contains(progressText, "fingerprint ") {
		t.Fatalf("progress:\n%s", progressText)
	}
	if strings.Count(progressText, "\n") != 1 || strings.Contains(progressText, "\r") || strings.Contains(progressText, "\x1b") {
		t.Fatalf("progress should be one plain line: %q", progressText)
	}
	if err != nil {
		t.Fatal(err)
	}

	byPort := map[int]EndpointResult{}
	for _, res := range summary.Results {
		if res.Confirmed || res.ExploitProbe {
			t.Fatalf("exploit flag set: %+v", res)
		}
		byPort[res.Port] = res
	}

	gotIIS := byPort[portOf(t, iis.URL)]
	if gotIIS.Verdict != fingerprint.VerdictCandidate || !gotIIS.IIS || !gotIIS.ASPNETFramework || gotIIS.Scheme != "http" || gotIIS.Status != 200 {
		t.Fatalf("iis: %+v", gotIIS)
	}
	gotNginx := byPort[portOf(t, nginx.URL)]
	if gotNginx.Verdict != fingerprint.VerdictNotIIS || gotNginx.IIS {
		t.Fatalf("nginx: %+v", gotNginx)
	}
	gotRedirect := byPort[portOf(t, redirect.URL)]
	if gotRedirect.Status != http.StatusFound || gotRedirect.Verdict != fingerprint.VerdictCandidate {
		t.Fatalf("redirect: %+v", gotRedirect)
	}
	if redirectRoot.Load() != 1 {
		t.Fatalf("redirect was requested %d times", redirectRoot.Load())
	}
	gotRaw := byPort[rawPort]
	if !gotRaw.Open || gotRaw.Scheme != "" || gotRaw.Verdict != VerdictNoHTTP {
		t.Fatalf("raw: %+v", gotRaw)
	}
	gotClosed := byPort[closedPort]
	if gotClosed.Open || gotClosed.Verdict != VerdictClosed {
		t.Fatalf("closed: %+v", gotClosed)
	}
	if summary.Counts.Candidates != 2 || summary.Counts.CVE105519 != 2 || summary.Counts.Confirmed != 0 || summary.Counts.HTTP != 3 || summary.Counts.Open != 4 {
		t.Fatalf("counts: %+v", summary.Counts)
	}
	if strings.Join(gotIIS.Exposures, ",") != fingerprint.CVEFramework+","+fingerprint.CVEIISPath {
		t.Fatalf("iis exposures: %v", gotIIS.Exposures)
	}
}

func TestRunSingleWorkerStillClassifiesEveryPort(t *testing.T) {
	first := serve(t, func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.WriteHeader(http.StatusOK)
	})
	second := serve(t, func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "nginx/1.27.0")
		w.WriteHeader(http.StatusNoContent)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	summary, err := Run(ctx, Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          []int{portOf(t, first.URL), portOf(t, second.URL), closedPort(t)},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Counts.Open != 2 || summary.Counts.HTTP != 2 || summary.Counts.Candidates != 1 || summary.Counts.CVE105519 != 1 || len(summary.Results) != 3 {
		t.Fatalf("counts %+v results %d", summary.Counts, len(summary.Results))
	}
}

func TestRunAssumeConfirmedMarksExposureCandidates(t *testing.T) {
	iis := serve(t, func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.WriteHeader(http.StatusOK)
	})
	nginx := serve(t, func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "nginx/1.27.0")
		w.WriteHeader(http.StatusOK)
	})

	summary, err := Run(context.Background(), Options{
		Hosts:           []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:           []int{portOf(t, iis.URL), portOf(t, nginx.URL)},
		ConnectTimeout:  300 * time.Millisecond,
		HTTPTimeout:     time.Second,
		Concurrency:     2,
		AssumeConfirmed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.AssumeConfirmed || summary.Counts.Confirmed != 1 || summary.Counts.Candidates != 1 {
		t.Fatalf("summary: %+v", summary)
	}
	byPort := map[int]EndpointResult{}
	for _, res := range summary.Results {
		byPort[res.Port] = res
	}
	hit := byPort[portOf(t, iis.URL)]
	if !hit.Confirmed || !hit.AssumedConfirmed || !strings.Contains(hit.Detail, "--assume-confirmed") {
		t.Fatalf("exposure candidate was not marked assumed: %+v", hit)
	}
	if strings.Contains(hit.Detail, "not confirmed") {
		t.Fatalf("assumed detail contradicts the confirmed flag: %s", hit.Detail)
	}
	miss := byPort[portOf(t, nginx.URL)]
	if miss.Confirmed || miss.AssumedConfirmed {
		t.Fatalf("non-IIS response was confirmed: %+v", miss)
	}
}

func TestRunHTTPSFallback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	summary, err := Run(context.Background(), Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          []int{portOf(t, srv.URL)},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    2 * time.Second,
		Concurrency:    1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Results) != 1 {
		t.Fatalf("results: %+v", summary.Results)
	}
	got := summary.Results[0]
	if got.Scheme != "https" || got.Verdict != fingerprint.VerdictCandidate || got.Status != http.StatusNoContent {
		t.Fatalf("tls fingerprint: %+v", got)
	}
}

func TestStreamKeepsCandidateWithoutStoringTheRange(t *testing.T) {
	iis := serve(t, func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.WriteHeader(http.StatusOK)
	})
	closed := closedPort(t)
	summary, err := Run(context.Background(), Options{
		Spans: []targets.Span{{
			First: netip.MustParseAddr("127.0.0.1"),
			Count: 1,
		}},
		Ports:          []int{portOf(t, iis.URL), closed},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.FullResults || summary.Hosts != 1 || summary.Jobs != 2 || summary.Dialed != 2 {
		t.Fatalf("summary: %+v", summary)
	}
	if summary.Counts.Candidates != 1 || summary.Counts.CVE105519 != 1 || summary.Counts.Open != 1 || summary.Counts.Confirmed != 0 {
		t.Fatalf("counts: %+v", summary.Counts)
	}
	if len(summary.Results) != 1 || summary.Results[0].Verdict != fingerprint.VerdictCandidate || summary.Results[0].Confirmed {
		t.Fatalf("kept: %+v", summary.Results)
	}
	if strings.Join(summary.Results[0].Exposures, ",") != fingerprint.CVEFramework+","+fingerprint.CVEIISPath {
		t.Fatalf("kept exposures: %v", summary.Results[0].Exposures)
	}
}

func TestCancelKeepsDetectionsAlreadyFound(t *testing.T) {
	started := make(chan struct{})
	iis := serve(t, func(w http.ResponseWriter, r *http.Request) {
		rejectUnexpected(t, r)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Set("X-Powered-By", "ASP.NET")
		w.WriteHeader(http.StatusOK)
		close(started)
	})
	_, holdPort := listenHold(t)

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

	var summary Summary
	var err error
	done := make(chan struct{})
	go func() {
		summary, err = Run(ctx, Options{
			Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			Ports:          []int{portOf(t, iis.URL), holdPort},
			ConnectTimeout: 300 * time.Millisecond,
			HTTPTimeout:    5 * time.Second,
			Concurrency:    2,
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not stop the scan")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
	found := false
	for _, res := range summary.Results {
		if res.Port == portOf(t, iis.URL) && res.Verdict == fingerprint.VerdictCandidate && !res.Confirmed {
			found = true
		}
	}
	if !found {
		t.Fatalf("finished detection was dropped: %+v", summary.Results)
	}
}

func listenHold(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			conn.Close()
		}
	})
	return ln, ln.Addr().(*net.TCPAddr).Port
}

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func rejectUnexpected(t *testing.T, r *http.Request) {
	t.Helper()
	if r.Method != http.MethodGet || r.URL.Path != "/" || r.URL.RawQuery != "" {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
	}
	uri := strings.ToLower(r.URL.RequestURI())
	if strings.Contains(uri, "..") || strings.Contains(uri, "%e2%80%9d") || strings.Contains(r.URL.Path, "\\") {
		t.Errorf("unexpected request URI %s", r.URL.RequestURI())
	}
	for _, key := range []string{"X-C", "X-NT", "X-Cmd", "Cookie"} {
		if r.Header.Get(key) != "" {
			t.Errorf("unexpected header %s", key)
		}
	}
}

func listenRaw(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	return ln, ln.Addr().(*net.TCPAddr).Port
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func portOf(t *testing.T, raw string) int {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// exploitFake answers the fingerprint on "/" and, when pocEnabled, the two
// verification requests with a complete whoami read-back.
func exploitFake(t *testing.T, pocEnabled bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Server", "Microsoft-IIS/10.0")
			w.Header().Set("X-AspNet-Version", "4.0.30319")
			w.Header().Set("X-Powered-By", "ASP.NET")
			w.WriteHeader(http.StatusOK)
			return
		}
		if !pocEnabled {
			t.Errorf("verification request reached a host without --poc: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-C") != "" {
			// The compile step throws after the shared constructor ran.
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("iis apppool\\defaultapppool\r\n" + poc.EndMarker + "\r\n"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRunPocMarksOnlyVerifiedHosts(t *testing.T) {
	verifiable := exploitFake(t, true)
	// patched still looks like IIS with ASP.NET Framework, but the
	// verification path does not exist, so it must stay out of affected.
	patched := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Server", "Microsoft-IIS/10.0")
			w.Header().Set("X-AspNet-Version", "4.0.30319")
			w.Header().Set("X-Powered-By", "ASP.NET")
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(patched.Close)

	summary, err := Run(context.Background(), Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          []int{portOf(t, verifiable.URL), portOf(t, patched.URL)},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    2 * time.Second,
		Concurrency:    2,
		Poc:            true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Poc || summary.Counts.Affected != 1 || summary.Counts.Candidates != 2 {
		t.Fatalf("counts: %+v poc=%v", summary.Counts, summary.Poc)
	}
	byPort := map[int]EndpointResult{}
	for _, res := range summary.Results {
		byPort[res.Port] = res
	}
	hit := byPort[portOf(t, verifiable.URL)]
	if !hit.Affected || hit.PocStatus != "verified" || hit.PocOutput != "iis apppool\\defaultapppool" {
		t.Fatalf("verified host: %+v", hit)
	}
	if !hit.ExploitProbe {
		t.Fatalf("the verification request must be marked: %+v", hit)
	}
	miss := byPort[portOf(t, patched.URL)]
	if miss.Affected || miss.PocStatus != "failed" || miss.PocOutput != "" {
		t.Fatalf("unverified host: %+v", miss)
	}
	if miss.Detail == "" {
		t.Fatal("a failed verification should keep its diagnosis")
	}
}

func TestRunWithoutPocSendsNoVerification(t *testing.T) {
	srv := exploitFake(t, false)
	summary, err := Run(context.Background(), Options{
		Hosts:          []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Ports:          []int{portOf(t, srv.URL)},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Poc || summary.Counts.Affected != 0 {
		t.Fatalf("counts: %+v poc=%v", summary.Counts, summary.Poc)
	}
	for _, res := range summary.Results {
		if res.Affected || res.PocStatus != "" || res.ExploitProbe {
			t.Fatalf("a plain scan ran a verification: %+v", res)
		}
	}
}

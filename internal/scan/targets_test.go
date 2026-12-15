package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nemesscan/internal/targets"
)

func TestRunUsesPerHostURLPorts(t *testing.T) {
	var hitsA, hitsB atomic.Int64
	serverA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsA.Add(1)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(serverA.Close)
	serverB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsB.Add(1)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(serverB.Close)

	portA, portB := portOf(t, serverA.URL), portOf(t, serverB.URL)
	ip := netip.MustParseAddr("127.0.0.1")
	summary, err := Run(context.Background(), Options{
		Hosts:          []netip.Addr{ip},
		Ports:          []int{portA, portB},
		HostSettings:   map[netip.Addr]HostSetting{ip: {Ports: []int{portB}, Name: "example.test"}},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if hitsA.Load() != 0 {
		t.Fatalf("default port was scanned despite the URL port override: %d hits", hitsA.Load())
	}
	if hitsB.Load() != 1 {
		t.Fatalf("URL port was scanned %d times, want 1", hitsB.Load())
	}
	if len(summary.Ports) != 1 || summary.Ports[0] != portB {
		t.Fatalf("summary ports: %v", summary.Ports)
	}
	if len(summary.Results) != 1 || summary.Results[0].Port != portB || summary.Counts.Open != 1 {
		t.Fatalf("results: %+v counts %+v", summary.Results, summary.Counts)
	}
}

func TestRunSendsHostnameInHostHeader(t *testing.T) {
	var gotHost atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost.Store(r.Host)
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	ip := netip.MustParseAddr("127.0.0.1")
	port := portOf(t, srv.URL)
	summary, err := Run(context.Background(), Options{
		Hosts:          []netip.Addr{ip},
		Ports:          []int{80},
		HostSettings:   map[netip.Addr]HostSetting{ip: {Ports: []int{port}, Name: "www.example.test"}},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Results) != 1 || summary.Results[0].IP != "127.0.0.1" {
		t.Fatalf("results: %+v", summary.Results)
	}
	host, _ := gotHost.Load().(string)
	if !strings.HasPrefix(host, "www.example.test") {
		t.Fatalf("Host header: %q", host)
	}
	if !strings.Contains(host, ":") {
		t.Fatalf("non-default port must be in the Host header: %q", host)
	}
}

func TestRunStreamMixedHostSettings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	port := portOf(t, srv.URL)
	ip := netip.MustParseAddr("127.0.0.1")
	summary, err := Run(context.Background(), Options{
		Spans:          []targets.Span{{First: ip, Count: 1}},
		Hosts:          []netip.Addr{ip},
		Ports:          []int{port},
		HostSettings:   map[netip.Addr]HostSetting{ip: {Ports: []int{port}, Name: "host.test"}},
		ConnectTimeout: 300 * time.Millisecond,
		HTTPTimeout:    time.Second,
		Concurrency:    2,
	})
	// This uses a span, so the stream path runs; both the span and the
	// explicit host are scheduled.
	if err != nil {
		t.Fatal(err)
	}
	if summary.Jobs != 2 || summary.Dialed != 2 {
		t.Fatalf("stream job count: jobs=%d dialed=%d", summary.Jobs, summary.Dialed)
	}
}

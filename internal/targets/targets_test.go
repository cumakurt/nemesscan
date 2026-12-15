package targets

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAddressPrefixAndFile(t *testing.T) {
	got, err := Load([]string{"192.0.2.10", "2001:db8::/126"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Addrs) != 5 || len(got.Spans) != 0 {
		t.Fatalf("got %d hosts (%v), want 5", len(got.Addrs), got.Addrs)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")
	body := "# lab\n192.0.2.1\n\n192.0.2.1\n192.0.2.2 # note\n192.0.2.0/30\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = Load([]string{"192.0.2.2"}, path)
	if err != nil {
		t.Fatal(err)
	}
	// /30 covers .0-.3, so the single addresses inside it are not repeated.
	if len(got.Addrs) != 0 || len(got.Spans) != 1 || got.Spans[0].Count != 4 || got.Spans[0].First.String() != "192.0.2.0" {
		t.Fatalf("got addrs %v spans %+v", got.Addrs, got.Spans)
	}
}

func TestLoadAcceptsNamesAndRejectsHugePrefixes(t *testing.T) {
	got, err := Load([]string{"example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Names) != 1 || got.Names[0].Host != "example.com" || len(got.Names[0].Ports) != 0 {
		t.Fatalf("names: %+v", got.Names)
	}
	if _, err := Load([]string{"2001:db8::/64"}, ""); err == nil {
		t.Fatal("expected a huge IPv6 prefix to be rejected")
	}
	got, err = Load([]string{"5.144.192.0/18", "2.84.0.0/14"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.HostCount() != 16384+262144 || len(got.Addrs) != 0 || len(got.Spans) != 2 {
		t.Fatalf("large prefixes were limited: %+v count %d", got.Spans, got.HostCount())
	}
}

func TestWholeIPv4SpaceIsRejected(t *testing.T) {
	if _, err := Load([]string{"0.0.0.0/0"}, ""); err == nil {
		t.Fatal("expected 0.0.0.0/0 to be rejected")
	}
	if _, err := Load([]string{"0.0.0.0/1", "128.0.0.0/1"}, ""); err == nil {
		t.Fatal("expected the two halves of the IPv4 space to be rejected")
	}

	set, err := Load([]string{"10.0.0.0/8"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if set.HostCount() != 1<<24 || len(set.Addrs) != 0 || set.Spans[0].First.String() != "10.0.0.0" {
		t.Fatalf("/8: %+v", set)
	}

	var got []string
	Span{First: set.Spans[0].First, Count: 2}.Each(func(addr netip.Addr) bool {
		got = append(got, addr.String())
		return true
	})
	if len(got) != 2 || got[0] != "10.0.0.0" || got[1] != "10.0.0.1" {
		t.Fatalf("walk: %v", got)
	}
	last := Span{First: netip.MustParseAddr("255.255.255.254"), Count: 2}
	got = nil
	last.Each(func(addr netip.Addr) bool {
		got = append(got, addr.String())
		return true
	})
	if len(got) != 2 || got[1] != "255.255.255.255" {
		t.Fatalf("end of space: %v", got)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("8080, 80,443,80")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Trim(strings.Join(ints(got), ","), "") != "80,443,8080" {
		t.Fatalf("got %v", got)
	}
	got, err = ParsePorts("8080-8082")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ints(got), ",") != "8080,8081,8082" {
		t.Fatalf("got %v", got)
	}
	if _, err := ParsePorts("1-200"); err == nil {
		t.Fatal("expected the port cap to reject 200 ports")
	}
	if _, err := ParsePorts("0"); err == nil {
		t.Fatal("expected port 0 to be rejected")
	}
	if _, err := ParsePorts("90-80"); err == nil {
		t.Fatal("expected a reversed range to be rejected")
	}
}

func ints(ports []int) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = itoa(p)
	}
	return out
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

func TestResolveHostnamesURLsAndPorts(t *testing.T) {
	set, err := Load([]string{
		"example.com",
		"https://secure.test",
		"http://web.test/path?x=1",
		"https://port.test:8443/x",
		"192.0.2.5",
		"http://192.0.2.6",
		"direct.test:8080",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	addrs := map[string][]netip.Addr{
		"example.com": {netip.MustParseAddr("192.0.2.10")},
		"secure.test": {netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("2001:db8::1")},
		"web.test":    {netip.MustParseAddr("192.0.2.12")},
		"port.test":   {netip.MustParseAddr("192.0.2.13")},
		"direct.test": {netip.MustParseAddr("192.0.2.14")},
	}
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		found, ok := addrs[host]
		if !ok {
			return nil, fmt.Errorf("no such host")
		}
		return found, nil
	}
	res, err := set.Resolve(context.Background(), []int{80, 443, 8080}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	byAddr := map[string]Host{}
	for _, h := range res.Hosts {
		byAddr[h.Addr.String()] = h
	}
	check := func(addr, ports, name string) {
		t.Helper()
		h, ok := byAddr[addr]
		if !ok {
			t.Fatalf("missing host %s in %+v", addr, res.Hosts)
		}
		if strings.Join(ints(h.Ports), ",") != ports || h.Name != name {
			t.Fatalf("%s: ports=%v name=%q, want %s %q", addr, h.Ports, h.Name, ports, name)
		}
	}
	check("192.0.2.5", "80,443,8080", "")
	check("192.0.2.6", "80", "")
	check("192.0.2.10", "80,443,8080", "example.com")
	check("192.0.2.11", "443", "secure.test")
	check("2001:db8::1", "443", "secure.test")
	check("192.0.2.12", "80", "web.test")
	check("192.0.2.13", "8443", "port.test")
	check("192.0.2.14", "8080", "direct.test")
}

func TestResolveReportsLookupFailure(t *testing.T) {
	set, err := Load([]string{"missing.test"}, "")
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, fmt.Errorf("dns failure")
	}
	if _, err := set.Resolve(context.Background(), []int{80}, lookup); err == nil || !strings.Contains(err.Error(), "missing.test") {
		t.Fatalf("resolve error: %v", err)
	}
	empty := func(ctx context.Context, host string) ([]netip.Addr, error) { return nil, nil }
	if _, err := set.Resolve(context.Background(), []int{80}, empty); err == nil {
		t.Fatal("empty lookup must be an error")
	}
}

func TestResolveExplicitPortWinsAndKeepsURLInsidePrefix(t *testing.T) {
	set, err := Load([]string{"http://192.0.2.5", "192.0.2.5", "10.0.0.0/30", "https://10.0.0.1:8443"}, "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := set.Resolve(context.Background(), []int{80, 443, 8080}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Spans) != 1 || res.Spans[0].Count != 4 {
		t.Fatalf("spans: %+v", res.Spans)
	}
	byAddr := map[string]Host{}
	for _, h := range res.Hosts {
		byAddr[h.Addr.String()] = h
	}
	if strings.Join(ints(byAddr["192.0.2.5"].Ports), ",") != "80" {
		t.Fatalf("explicit port did not win: %+v", byAddr["192.0.2.5"])
	}
	covered := byAddr["10.0.0.1"]
	if strings.Join(ints(covered.Ports), ",") != "8443" {
		t.Fatalf("explicit non-default port inside prefix was dropped: %+v", covered)
	}
	// A port already in the prefix defaults is left to the prefix; no duplicate job.
	if _, ok := byAddr["10.0.0.0"]; ok {
		t.Fatalf("span address leaked into hosts: %+v", res.Hosts)
	}
}

func TestLoadRejectsInvalidSpecs(t *testing.T) {
	for _, spec := range []string{
		"ftp://example.com",
		"http://",
		"http://user:pass@example.com",
		"http://example.com:99999",
		"bad host",
		"example.com:abc",
		"http://exa mple.com",
	} {
		if _, err := Load([]string{spec}, ""); err == nil {
			t.Errorf("%q was accepted", spec)
		}
	}
}

package targets

import (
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

func TestLoadRejectsNamesAndHugePrefixes(t *testing.T) {
	if _, err := Load([]string{"example.com"}, ""); err == nil {
		t.Fatal("expected a hostname to be rejected")
	}
	if _, err := Load([]string{"2001:db8::/64"}, ""); err == nil {
		t.Fatal("expected a huge IPv6 prefix to be rejected")
	}
	got, err := Load([]string{"5.144.192.0/18", "2.84.0.0/14"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.HostCount() != 16384+262144 || len(got.Addrs) != 0 || len(got.Spans) != 2 {
		t.Fatalf("large prefixes were limited: %+v count %d", got.Spans, got.HostCount())
	}
}

func TestWholeIPv4SpaceStreams(t *testing.T) {
	set, err := Load([]string{"0.0.0.0/0"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if set.HostCount() != 1<<32 || len(set.Addrs) != 0 || len(set.Spans) != 1 {
		t.Fatalf("set: %+v count %d", set, set.HostCount())
	}
	if set.Spans[0].First.String() != "0.0.0.0" || set.Spans[0].Count != 1<<32 {
		t.Fatalf("span: %+v", set.Spans[0])
	}

	set, err = Load([]string{"0.0.0.0/1", "128.0.0.0/1", "192.0.2.10"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if set.HostCount() != 1<<32 || len(set.Addrs) != 0 || len(set.Spans) != 1 {
		t.Fatalf("merged set: %+v count %d", set, set.HostCount())
	}

	set, err = Load([]string{"10.0.0.0/8"}, "")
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

// Package targets parses IP addresses, CIDR prefixes, and port lists.
package targets

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// HardMaxHosts is the largest IPv6 prefix this scanner will expand into memory.
// IPv4 prefixes are never expanded; they are walked one address at a time.
const HardMaxHosts = 65536

// MaxPorts is the largest port list accepted in one scan.
const MaxPorts = 128

// DefaultPorts are used when the caller does not pass --port.
var DefaultPorts = []int{80, 443, 8080}

// Span is a contiguous IPv4 range walked during the scan.
// Count is the number of addresses beginning at First, including both ends.
type Span struct {
	First netip.Addr
	Count uint64
}

// NameTarget is one hostname target with the ports its spec chose. A nil
// Ports means the scan default ports apply.
type NameTarget struct {
	Host  string
	Ports []int
}

// Set is the fully parsed target list.
// Addrs holds expanded hosts. Spans holds IPv4 prefixes too large to expand.
// Names holds hostnames still waiting for DNS resolution. Ports maps an
// address given with explicit ports (a URL or host:port spec) to that set.
type Set struct {
	Addrs []netip.Addr
	Spans []Span
	Names []NameTarget
	Ports map[netip.Addr][]int
}

// Resolved is a target list with hostnames mapped to addresses.
type Resolved struct {
	Hosts []Host
	Spans []Span
}

// Host is one resolved address with its ports and, for hostname targets, the
// name to send in the Host header and TLS SNI.
type Host struct {
	Addr  netip.Addr
	Ports []int
	Name  string
}

// LookupFunc resolves a hostname to its addresses.
type LookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// DefaultLookup uses the system resolver.
func DefaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// HostCount is the number of addresses that will be scanned.
func (s Set) HostCount() uint64 {
	n := uint64(len(s.Addrs))
	for _, sp := range s.Spans {
		n += sp.Count
	}
	return n
}

// Each calls fn for every address in the span, from First through the last.
// It stops when fn returns false.
func (s Span) Each(fn func(netip.Addr) bool) {
	if s.Count == 0 || !s.First.IsValid() {
		return
	}
	addr := s.First.Unmap()
	for i := uint64(0); i < s.Count; i++ {
		if !fn(addr) {
			return
		}
		if i+1 == s.Count {
			return
		}
		next := addr.Next()
		if !next.IsValid() {
			return
		}
		addr = next
	}
}

// Load reads IP addresses, CIDR prefixes, hostnames, and http(s) URLs from
// specs and, when path is not empty, from a file. Single addresses are
// returned in ascending order with duplicates removed. Every address in a
// prefix is included. IPv4 prefixes are returned as spans and are not limited
// by count. Hostnames are resolved later by Resolve.
func Load(specs []string, path string) (Set, error) {
	acc := newAccumulator()
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		entry, err := expand(spec)
		if err != nil {
			return Set{}, fmt.Errorf("target %q: %w", spec, err)
		}
		acc.add(entry)
	}

	if path != "" {
		if err := loadFile(path, acc); err != nil {
			return Set{}, err
		}
	}
	return acc.set()
}

type accumulator struct {
	addrs []netip.Addr
	spans []Span
	names []NameTarget
	ports map[netip.Addr][]int
}

func newAccumulator() *accumulator {
	return &accumulator{ports: make(map[netip.Addr][]int)}
}

type parsed struct {
	addrs []netip.Addr
	span  *Span
	name  string
	ports []int
}

func (a *accumulator) add(p parsed) {
	a.addrs = append(a.addrs, p.addrs...)
	if p.span != nil {
		a.spans = append(a.spans, *p.span)
	}
	if p.name != "" {
		ports := append([]int(nil), p.ports...)
		a.names = append(a.names, NameTarget{Host: p.name, Ports: ports})
	}
	if len(p.ports) > 0 && len(p.addrs) > 0 {
		for _, addr := range p.addrs {
			a.ports[addr] = mergePortList(a.ports[addr], p.ports)
		}
	}
}

func (a *accumulator) set() (Set, error) {
	spans := mergeSpans(a.spans)
	if err := rejectFullIPv4(spans); err != nil {
		return Set{}, err
	}
	// A large prefix already covers the addresses inside it, so a plain
	// address inside the prefix is dropped. An address with explicit ports is
	// kept: the URL asked for that port, not the prefix defaults.
	addrs := make([]netip.Addr, 0, len(a.addrs))
	for _, addr := range a.addrs {
		if _, explicit := a.ports[addr]; !explicit && covered(addr, spans) {
			continue
		}
		addrs = append(addrs, addr)
	}
	slices.SortFunc(addrs, func(x, y netip.Addr) int { return x.Compare(y) })
	addrs = dedupeSorted(addrs)
	names := dedupeNames(a.names)
	if len(addrs) == 0 && len(spans) == 0 && len(names) == 0 {
		return Set{}, fmt.Errorf("no targets: pass --target or --file")
	}
	return Set{Addrs: addrs, Spans: spans, Names: names, Ports: a.ports}, nil
}

func mergePortList(existing, more []int) []int {
	out := append(append([]int(nil), existing...), more...)
	slices.Sort(out)
	return slices.Compact(out)
}

func dedupeNames(in []NameTarget) []NameTarget {
	out := make([]NameTarget, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, nt := range in {
		key := nt.Host + "|" + intsKey(nt.Ports)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, nt)
	}
	return out
}

func intsKey(ports []int) string {
	var b strings.Builder
	for i, p := range ports {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(p))
	}
	return b.String()
}

func loadFile(path string, acc *accumulator) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open target file: %w", err)
	}
	defer f.Close()
	return parseLines(f, path, acc)
}

func parseLines(r io.Reader, name string, acc *accumulator) error {
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		entry, err := expand(fields[0])
		if err != nil {
			return fmt.Errorf("%s:%d: target %q: %w", name, line, fields[0], err)
		}
		acc.add(entry)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read target file: %w", err)
	}
	return nil
}

func expand(spec string) (parsed, error) {
	if strings.Contains(spec, "://") {
		return expandURL(spec)
	}
	if strings.Contains(spec, "/") {
		prefix, err := netip.ParsePrefix(spec)
		if err != nil {
			return parsed{}, fmt.Errorf("expected an IP address, CIDR prefix, hostname, or URL")
		}
		addrs, span, err := expandPrefix(prefix)
		if err != nil {
			return parsed{}, err
		}
		return parsed{addrs: addrs, span: span}, nil
	}
	if addr, err := netip.ParseAddr(spec); err == nil {
		return parsed{addrs: []netip.Addr{addr.Unmap()}}, nil
	}
	host, port, ok, err := splitHostPort(spec)
	if err != nil {
		return parsed{}, err
	}
	if ok {
		if addr, err := netip.ParseAddr(host); err == nil {
			return parsed{addrs: []netip.Addr{addr.Unmap()}, ports: []int{port}}, nil
		}
		if !validHostname(host) {
			return parsed{}, fmt.Errorf("invalid hostname %q", host)
		}
		return parsed{name: normalizeHost(host), ports: []int{port}}, nil
	}
	if !validHostname(spec) {
		return parsed{}, fmt.Errorf("expected an IP address, CIDR prefix, hostname, or URL")
	}
	return parsed{name: normalizeHost(spec)}, nil
}

// splitHostPort recognizes host:port and [ipv6]:port. A bare IPv6 literal is
// already handled by ParseAddr before this runs.
func splitHostPort(spec string) (host string, port int, ok bool, err error) {
	if !strings.Contains(spec, ":") {
		return "", 0, false, nil
	}
	host, portText, err := net.SplitHostPort(spec)
	if err != nil {
		return "", 0, false, fmt.Errorf("expected host:port with a numeric port")
	}
	port, err = parsePort(portText)
	if err != nil {
		return "", 0, false, fmt.Errorf("invalid port %q", portText)
	}
	if host == "" {
		return "", 0, false, fmt.Errorf("missing host")
	}
	return host, port, true, nil
}

func expandURL(spec string) (parsed, error) {
	u, err := url.Parse(spec)
	if err != nil {
		return parsed{}, fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return parsed{}, fmt.Errorf("unsupported URL scheme %q (use http or https)", u.Scheme)
	}
	if u.User != nil {
		return parsed{}, fmt.Errorf("credentials in a target URL are not supported")
	}
	host := u.Hostname()
	if host == "" {
		return parsed{}, fmt.Errorf("URL has no host")
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		port, err = parsePort(u.Port())
		if err != nil {
			return parsed{}, fmt.Errorf("invalid port %q", u.Port())
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return parsed{addrs: []netip.Addr{addr.Unmap()}, ports: []int{port}}, nil
	}
	if !validHostname(host) {
		return parsed{}, fmt.Errorf("invalid hostname %q", host)
	}
	return parsed{name: normalizeHost(host), ports: []int{port}}, nil
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// validHostname accepts ASCII DNS labels, including internal names with '_'.
func validHostname(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

// portsWithin reports whether every port is in the default list.
func portsWithin(ports, defaults []int) bool {
	for _, p := range ports {
		found := false
		for _, d := range defaults {
			if p == d {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Resolve maps hostname targets to addresses and computes each host's port
// list. Explicit ports from a URL or host:port spec win over defaultPorts.
// lookup nil uses the system resolver.
func (s Set) Resolve(ctx context.Context, defaultPorts []int, lookup LookupFunc) (Resolved, error) {
	if lookup == nil {
		lookup = DefaultLookup
	}
	type state struct {
		explicit map[int]bool
		name     string
	}
	states := make(map[netip.Addr]*state)
	get := func(addr netip.Addr) *state {
		st := states[addr]
		if st == nil {
			st = &state{explicit: make(map[int]bool)}
			states[addr] = st
		}
		return st
	}
	addExplicit := func(st *state, ports []int) {
		for _, p := range ports {
			st.explicit[p] = true
		}
	}
	for _, addr := range s.Addrs {
		st := get(addr.Unmap())
		if ports, ok := s.Ports[addr]; ok {
			addExplicit(st, ports)
		}
	}
	for _, nt := range s.Names {
		addrs, err := lookup(ctx, nt.Host)
		if err != nil {
			return Resolved{}, fmt.Errorf("resolve %q: %w", nt.Host, err)
		}
		added := false
		for _, addr := range addrs {
			if !addr.IsValid() {
				continue
			}
			addr = addr.Unmap()
			added = true
			st := get(addr)
			if len(nt.Ports) > 0 {
				addExplicit(st, nt.Ports)
			}
			if st.name == "" {
				st.name = nt.Host
			}
		}
		if !added {
			return Resolved{}, fmt.Errorf("resolve %q: no addresses found", nt.Host)
		}
	}
	sorted := make([]netip.Addr, 0, len(states))
	for addr := range states {
		sorted = append(sorted, addr)
	}
	slices.SortFunc(sorted, func(x, y netip.Addr) int { return x.Compare(y) })
	defaults := append([]int(nil), defaultPorts...)
	slices.Sort(defaults)
	hosts := make([]Host, 0, len(sorted))
	for _, addr := range sorted {
		st := states[addr]
		var ports []int
		if len(st.explicit) > 0 {
			ports = make([]int, 0, len(st.explicit))
			for p := range st.explicit {
				ports = append(ports, p)
			}
			slices.Sort(ports)
		} else {
			ports = append([]int(nil), defaults...)
		}
		if covered(addr, s.Spans) && portsWithin(ports, defaults) {
			// The prefix already scans this address on these ports.
			continue
		}
		hosts = append(hosts, Host{Addr: addr, Ports: ports, Name: st.name})
	}
	return Resolved{Hosts: hosts, Spans: s.Spans}, nil
}

func expandPrefix(prefix netip.Prefix) ([]netip.Addr, *Span, error) {
	prefix = prefix.Masked()
	addr := prefix.Addr().Unmap()
	bits := addr.BitLen() - prefix.Bits()
	if bits < 0 {
		return nil, nil, fmt.Errorf("invalid prefix")
	}
	if bits >= 64 || (!addr.Is4() && bits > 16) {
		return nil, nil, fmt.Errorf("prefix %s has more than %d addresses", prefix, HardMaxHosts)
	}
	n := uint64(1) << uint(bits)
	if addr.Is4() && n >= 1<<32 {
		return nil, nil, fmt.Errorf("prefix %s scans the entire IPv4 address space and is not allowed", prefix)
	}
	if addr.Is4() {
		return nil, &Span{First: addr, Count: n}, nil
	}

	out := make([]netip.Addr, 0, int(n))
	for cur := prefix.Addr(); prefix.Contains(cur); {
		out = append(out, cur.Unmap())
		next := cur.Next()
		if !next.IsValid() {
			break
		}
		cur = next
	}
	return out, nil, nil
}

type v4Range struct {
	start uint32
	end   uint64
}

func mergeSpans(spans []Span) []Span {
	if len(spans) == 0 {
		return nil
	}
	ranges := make([]v4Range, 0, len(spans))
	for _, sp := range spans {
		start, ok := ipv4Index(sp.First)
		if !ok || sp.Count == 0 {
			continue
		}
		ranges = append(ranges, v4Range{start: start, end: uint64(start) + sp.Count})
	}
	if len(ranges) == 0 {
		return nil
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	merged := []v4Range{ranges[0]}
	for _, cur := range ranges[1:] {
		last := &merged[len(merged)-1]
		if uint64(cur.start) <= last.end {
			if cur.end > last.end {
				last.end = cur.end
			}
			continue
		}
		merged = append(merged, cur)
	}
	out := make([]Span, len(merged))
	for i, rg := range merged {
		out[i] = Span{First: addrFromIPv4(rg.start), Count: rg.end - uint64(rg.start)}
	}
	return out
}

func rejectFullIPv4(spans []Span) error {
	for _, sp := range spans {
		start, ok := ipv4Index(sp.First)
		if ok && start == 0 && sp.Count >= 1<<32 {
			return fmt.Errorf("0.0.0.0/0 scans the entire IPv4 address space and is not allowed")
		}
	}
	return nil
}

func withoutCovered(addrs []netip.Addr, spans []Span) []netip.Addr {
	if len(spans) == 0 {
		return addrs
	}
	kept := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if !covered(addr, spans) {
			kept = append(kept, addr)
		}
	}
	return kept
}

func covered(addr netip.Addr, spans []Span) bool {
	idx, ok := ipv4Index(addr)
	if !ok {
		return false
	}
	u := uint64(idx)
	for _, sp := range spans {
		start, ok := ipv4Index(sp.First)
		if !ok {
			continue
		}
		if u >= uint64(start) && u < uint64(start)+sp.Count {
			return true
		}
	}
	return false
}

func ipv4Index(addr netip.Addr) (uint32, bool) {
	addr = addr.Unmap()
	if !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
}

func addrFromIPv4(u uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)})
}

func dedupeSorted(in []netip.Addr) []netip.Addr {
	if len(in) == 0 {
		return nil
	}
	out := in[:1:1]
	for _, addr := range in[1:] {
		if addr.Compare(out[len(out)-1]) != 0 {
			out = append(out, addr)
		}
	}
	return out
}

// ParsePorts parses a comma-separated list of ports and inclusive ranges
// such as "80,443,8080-8082". The result is sorted and de-duplicated.
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty port list")
	}

	seen := make(map[int]struct{})
	var ports []int
	add := func(p int) error {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port %d is outside 1-65535", p)
		}
		if _, ok := seen[p]; ok {
			return nil
		}
		if len(seen) >= MaxPorts {
			return fmt.Errorf("port list exceeds %d ports", MaxPorts)
		}
		seen[p] = struct{}{}
		ports = append(ports, p)
		return nil
	}

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			start, err := parsePort(bounds[0])
			if err != nil {
				return nil, err
			}
			end, err := parsePort(bounds[1])
			if err != nil {
				return nil, err
			}
			if end < start {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := start; p <= end; p++ {
				if err := add(p); err != nil {
					return nil, err
				}
			}
			continue
		}
		p, err := parsePort(part)
		if err != nil {
			return nil, err
		}
		if err := add(p); err != nil {
			return nil, err
		}
	}

	if len(ports) == 0 {
		return nil, fmt.Errorf("empty port list")
	}
	slices.Sort(ports)
	return ports, nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

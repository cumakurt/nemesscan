// Package targets parses IP addresses, CIDR prefixes, and port lists.
package targets

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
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

// Set is the fully parsed target list.
// Addrs holds expanded hosts. Spans holds IPv4 prefixes too large to expand.
type Set struct {
	Addrs []netip.Addr
	Spans []Span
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

// Load reads IP addresses and CIDR prefixes from specs and, when path is
// not empty, from a file. Single addresses are returned in ascending order
// with duplicates removed. Every address in a prefix is included.
// IPv4 prefixes are returned as spans and are not limited by count.
func Load(specs []string, path string) (Set, error) {
	var addrs []netip.Addr
	var spans []Span
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		expanded, span, err := expand(spec)
		if err != nil {
			return Set{}, fmt.Errorf("target %q: %w", spec, err)
		}
		addrs = append(addrs, expanded...)
		if span != nil {
			spans = append(spans, *span)
		}
	}

	if path != "" {
		fromFile, fileSpans, err := loadFile(path)
		if err != nil {
			return Set{}, err
		}
		addrs = append(addrs, fromFile...)
		spans = append(spans, fileSpans...)
	}

	spans = mergeSpans(spans)
	if err := rejectFullIPv4(spans); err != nil {
		return Set{}, err
	}
	addrs = withoutCovered(addrs, spans)
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	addrs = dedupeSorted(addrs)
	if len(addrs) == 0 && len(spans) == 0 {
		return Set{}, fmt.Errorf("no targets: pass --target or --file")
	}
	return Set{Addrs: addrs, Spans: spans}, nil
}

func loadFile(path string) ([]netip.Addr, []Span, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open target file: %w", err)
	}
	defer f.Close()
	return parseLines(f, path)
}

func parseLines(r io.Reader, name string) ([]netip.Addr, []Span, error) {
	sc := bufio.NewScanner(r)
	var addrs []netip.Addr
	var spans []Span
	line := 0
	for sc.Scan() {
		line++
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		expanded, span, err := expand(fields[0])
		if err != nil {
			return nil, nil, fmt.Errorf("%s:%d: target %q: %w", name, line, fields[0], err)
		}
		addrs = append(addrs, expanded...)
		if span != nil {
			spans = append(spans, *span)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("read target file: %w", err)
	}
	return addrs, spans, nil
}

func expand(spec string) ([]netip.Addr, *Span, error) {
	if strings.Contains(spec, "/") {
		prefix, err := netip.ParsePrefix(spec)
		if err != nil {
			return nil, nil, fmt.Errorf("expected an IP address or CIDR prefix")
		}
		return expandPrefix(prefix)
	}
	addr, err := netip.ParseAddr(spec)
	if err != nil {
		return nil, nil, fmt.Errorf("expected an IP address or CIDR prefix")
	}
	return []netip.Addr{addr.Unmap()}, nil, nil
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

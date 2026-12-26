package review

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// There are 65,535 ports for TCP, as many for UDP, and billions of addresses to
// come from. This file holds the trick that makes it possible to try them all.
//
// A rule about ports 8000 to 9000 treats all of those the same, so one visitor is
// enough to find out what happens in that whole stretch. A new stretch only begins
// where some rule starts or stops applying. While reading the rules, we put a mark
// at each of those places.

type portRange struct{ first, last int }

const lastPort = 65535

type portMarks map[int]bool

func (m portMarks) add(ranges []portRange) {
	for _, r := range ranges {
		for _, port := range []int{r.first, r.last + 1} {
			if port >= 1 && port <= lastPort {
				m[port] = true
			}
		}
	}
}

// stretches cuts all ports into pieces, with a new piece at every mark.
func (m portMarks) stretches() []portRange {
	starts := slices.Sorted(maps.Keys(m))
	if len(starts) == 0 || starts[0] != 1 {
		starts = slices.Insert(starts, 0, 1)
	}
	var pieces []portRange
	for i, first := range starts {
		last := lastPort
		if i+1 < len(starts) {
			last = starts[i+1] - 1
		}
		pieces = append(pieces, portRange{first, last})
	}
	return pieces
}

type addressRange struct{ first, last netip.Addr }

var (
	allAddresses = map[string]addressRange{"ip": mustRead("0.0.0.0/0"), "ip6": mustRead("::/0")}
	// Nobody comes from these. The first two are how a computer calls itself, and the
	// others stand for groups of computers. Linux refuses such visitors by itself.
	impossible = []addressRange{mustRead("127.0.0.0/8"), mustRead("::1"), mustRead("224.0.0.0/4"), mustRead("ff00::/8")}
)

func mustRead(text string) addressRange {
	r, ok := readRange(text)
	if !ok {
		panic("not an address: " + text)
	}
	return r
}

// readRange understands "10.0.0.5", "10.0.0.0/8" and "10.0.0.1-10.0.0.9".
func readRange(text string) (addressRange, bool) {
	if a, err := netip.ParseAddr(text); err == nil {
		return addressRange{a, a}, true
	}
	if from, to, ok := strings.Cut(text, "-"); ok {
		first, err1 := netip.ParseAddr(from)
		last, err2 := netip.ParseAddr(to)
		r := addressRange{first, last}
		return r, err1 == nil && err2 == nil && r.inOrder()
	}
	p, err := netip.ParsePrefix(text)
	return addressRange{p.Masked().Addr(), lastAddress(p)}, err == nil
}

// lastAddress returns the end of a network, such as 10.255.255.255 for 10.0.0.0/8.
func lastAddress(p netip.Prefix) netip.Addr {
	bytes := p.Addr().AsSlice()
	for i := max(p.Bits(), 0); i < len(bytes)*8; i++ {
		bytes[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(bytes)
	return a
}

// inOrder reports whether the range has a start and an end that fit together.
func (r addressRange) inOrder() bool {
	return r.first.BitLen() == r.last.BitLen() && r.first.Compare(r.last) <= 0
}

func (r addressRange) contains(a netip.Addr) bool {
	return r.first.Compare(a) <= 0 && a.Compare(r.last) <= 0
}

func anyContains(ranges []addressRange, a netip.Addr) bool {
	return slices.ContainsFunc(ranges, func(r addressRange) bool { return r.contains(a) })
}

type addressMarks map[netip.Addr]bool

func (m addressMarks) add(ranges []addressRange) {
	for _, r := range ranges {
		m[r.first] = true
		if after := r.last.Next(); after.IsValid() {
			m[after] = true
		}
	}
}

// stretches does the same for addresses as it does for ports.
func (m addressMarks) stretches(family string) []addressRange {
	all := allAddresses[family]
	starts := []netip.Addr{all.first}
	for a := range m {
		if all.contains(a) && a != all.first {
			starts = append(starts, a)
		}
	}
	slices.SortFunc(starts, netip.Addr.Compare)
	var pieces []addressRange
	for i, first := range starts {
		last := all.last
		if i+1 < len(starts) {
			last = starts[i+1].Prev()
		}
		pieces = append(pieces, addressRange{first, last})
	}
	return pieces
}

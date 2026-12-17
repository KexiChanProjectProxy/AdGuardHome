package dnsroute

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
)

// ipRange is an inclusive range of IP addresses of the same family.
type ipRange struct {
	from netip.Addr
	to   netip.Addr
}

// ipSet is a set of IP addresses stored as sorted non-overlapping ranges.
type ipSet struct {
	ranges []ipRange
}

// parseIPSet parses the IP addresses and networks into a set.
func parseIPSet(strs []string) (s *ipSet, err error) {
	ranges := make([]ipRange, 0, len(strs))
	for _, str := range strs {
		var p netip.Prefix
		p, err = netip.ParsePrefix(str)
		if err != nil {
			addr, addrErr := netip.ParseAddr(str)
			if addrErr != nil {
				return nil, fmt.Errorf("bad ip address or network %q", str)
			}

			p = netip.PrefixFrom(addr, addr.BitLen())
		}

		ranges = append(ranges, prefixRange(p))
	}

	return newIPSet(ranges), nil
}

// prefixRange returns the range of addresses of p.
func prefixRange(p netip.Prefix) (r ipRange) {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}

	p = p.Masked()
	from := p.Addr()

	to := from.As16()
	start := 0
	if from.Is4() {
		start = 12
	}

	for bit := start*8 + p.Bits(); bit < 128; bit++ {
		to[bit/8] |= 1 << (7 - bit%8)
	}

	toAddr := netip.AddrFrom16(to)
	if from.Is4() {
		toAddr = toAddr.Unmap()
	}

	return ipRange{from: from, to: toAddr}
}

// newIPSet returns a set of the ranges, which may overlap and be unsorted.
func newIPSet(ranges []ipRange) (s *ipSet) {
	slices.SortFunc(ranges, func(a, b ipRange) (res int) {
		return a.from.Compare(b.from)
	})

	merged := make([]ipRange, 0, len(ranges))
	for _, r := range ranges {
		last := len(merged) - 1
		if last >= 0 && merged[last].to.Is4() == r.from.Is4() {
			next := merged[last].to.Next()
			if r.from.Compare(merged[last].to) <= 0 || (next.IsValid() && next == r.from) {
				if r.to.Compare(merged[last].to) > 0 {
					merged[last].to = r.to
				}

				continue
			}
		}

		merged = append(merged, r)
	}

	return &ipSet{ranges: merged}
}

// contains returns true if ip is in s.  s may be nil.
func (s *ipSet) contains(ip netip.Addr) (ok bool) {
	if s == nil || !ip.IsValid() {
		return false
	}

	ip = ip.Unmap()
	i := sort.Search(len(s.ranges), func(i int) (ok bool) {
		return s.ranges[i].to.Compare(ip) >= 0
	})

	return i < len(s.ranges) && s.ranges[i].from.Compare(ip) <= 0
}

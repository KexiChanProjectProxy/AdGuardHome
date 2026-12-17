package dnsroute

import (
	"bufio"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/sagernet/sing/common/domain"
	"github.com/sagernet/sing/common/varbin"
)

// srsMagic is the magic of the sing-box binary rule set files.
var srsMagic = [3]byte{'S', 'R', 'S'}

// srsMaxVersion is the latest supported version of the sing-box binary rule set
// format.
const srsMaxVersion = 5

// The item types of the sing-box binary rule set format.
const (
	srsItemQueryType uint8 = iota
	srsItemNetwork
	srsItemDomain
	srsItemDomainKeyword
	srsItemDomainRegex
	srsItemSourceIPCIDR
	srsItemIPCIDR
	srsItemSourcePort
	srsItemSourcePortRange
	srsItemPort
	srsItemPortRange
	srsItemProcessName
	srsItemProcessPath
	srsItemPackageName
	srsItemWIFISSID
	srsItemWIFIBSSID
	srsItemAdGuardDomain
	srsItemProcessPathRegex
	srsItemNetworkType
	srsItemNetworkIsExpensive
	srsItemNetworkIsConstrained
	srsItemNetworkInterfaceAddress
	srsItemDefaultInterfaceAddress
	srsItemPackageNameRegex
	srsItemFinal uint8 = 0xFF
)

// maxSRSListLen is the maximum length of a list in a binary rule set, to
// prevent huge allocations for malformed files.
const maxSRSListLen = 1 << 24

// readSRS reads the rules from a sing-box binary rule set.
func readSRS(r io.Reader) (rules []matcher, err error) {
	var magic [3]byte
	_, err = io.ReadFull(r, magic[:])
	if err != nil {
		return nil, fmt.Errorf("reading magic: %w", err)
	} else if magic != srsMagic {
		return nil, errors.Error("not a sing-box binary rule set")
	}

	var version [1]byte
	_, err = io.ReadFull(r, version[:])
	if err != nil {
		return nil, fmt.Errorf("reading version: %w", err)
	} else if version[0] > srsMaxVersion {
		return nil, fmt.Errorf("unsupported rule set version %d", version[0])
	}

	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("decompressing: %w", err)
	}
	defer func() { err = errors.WithDeferred(err, zr.Close()) }()

	br := bufio.NewReader(zr)
	n, err := readSRSLen(br)
	if err != nil {
		return nil, fmt.Errorf("reading rule count: %w", err)
	}

	rules = make([]matcher, 0, n)
	for i := range n {
		var m matcher
		m, err = readSRSRule(br, 0)
		if err != nil {
			return nil, fmt.Errorf("reading rule at index %d: %w", i, err)
		}

		rules = append(rules, m)
	}

	return rules, nil
}

// readSRSLen reads the length of a list.
func readSRSLen(r varbin.Reader) (n uint64, err error) {
	n, err = binary.ReadUvarint(r)
	if err != nil {
		return 0, err
	} else if n > maxSRSListLen {
		return 0, fmt.Errorf("list too long: %d", n)
	}

	return n, nil
}

// readSRSRule reads a default or logical rule.
func readSRSRule(r varbin.Reader, depth int) (m matcher, err error) {
	if depth > maxLogicalDepth {
		return nil, errors.Error("logical rule nested too deep")
	}

	ruleType, err := r.ReadByte()
	if err != nil {
		return nil, err
	}

	switch ruleType {
	case 0:
		return readSRSDefaultRule(r)
	case 1:
		return readSRSLogicalRule(r, depth)
	default:
		return nil, fmt.Errorf("unknown rule type %d", ruleType)
	}
}

// srsRuleItems accumulates the items of a default rule read from a binary rule
// set.
type srsRuleItems struct {
	rule        *defaultRule
	sourceIPs   *ipSet
	ips         *ipSet
	keywords    []string
	regexes     []string
	unsupported bool
}

// readSRSDefaultRule reads the items of a default rule.
func readSRSDefaultRule(r varbin.Reader) (rule *defaultRule, err error) {
	acc := &srsRuleItems{rule: &defaultRule{}}
	for {
		var itemType byte
		itemType, err = r.ReadByte()
		if err != nil {
			return nil, err
		}

		if itemType == srsItemFinal {
			var invert byte
			invert, err = r.ReadByte()
			if err != nil {
				return nil, err
			}

			acc.rule.invert = invert != 0

			return acc.finish()
		}

		err = acc.readItem(r, itemType)
		if err != nil {
			return nil, fmt.Errorf("reading item of type %d: %w", itemType, err)
		}
	}
}

// readItem reads the item of the type into acc.
func (acc *srsRuleItems) readItem(r varbin.Reader, itemType byte) (err error) {
	rule := acc.rule
	switch itemType {
	case srsItemQueryType:
		var types []uint16
		types, err = readSRSUint16s(r)
		rule.items = append(rule.items, queryTypeItem(types))
	case srsItemNetwork:
		var networks []string
		networks, err = readSRSStrings(r)
		rule.items = append(rule.items, networkItem(lowerAll(networks)))
	case srsItemDomain:
		var dm *domain.Matcher
		dm, err = domain.ReadMatcher(r)
		rule.destination = append(rule.destination, &domainItem{m: dm})
	case srsItemDomainKeyword:
		acc.keywords, err = readSRSStrings(r)
	case srsItemDomainRegex:
		acc.regexes, err = readSRSStrings(r)
	case srsItemSourceIPCIDR:
		acc.sourceIPs, err = readSRSIPSet(r)
	case srsItemIPCIDR:
		acc.ips, err = readSRSIPSet(r)
	case srsItemAdGuardDomain:
		var am *domain.AdGuardMatcher
		am, err = domain.ReadAdGuardMatcher(r)
		rule.destination = append(rule.destination, &adGuardItem{m: am})
	default:
		acc.unsupported = true
		err = skipSRSItem(r, itemType)
	}

	return err
}

// finish returns the rule with all the items read.
func (acc *srsRuleItems) finish() (r *defaultRule, err error) {
	r = acc.rule
	if acc.unsupported {
		r.items = append(r.items, neverItem{})
	}

	items, err := newDomainItems(nil, nil, acc.keywords, acc.regexes)
	if err != nil {
		return nil, err
	}

	r.destination = append(r.destination, items...)
	if acc.sourceIPs != nil {
		r.source = append(r.source, (*sourceIPItem)(acc.sourceIPs))
	}

	r.ipCIDR = acc.ips

	return r, nil
}

// srsStringsItems are the item types with a list of strings that can't be
// matched by a DNS server.
var srsStringsItems = map[byte]bool{
	srsItemSourcePortRange:  true,
	srsItemPortRange:        true,
	srsItemProcessName:      true,
	srsItemProcessPath:      true,
	srsItemProcessPathRegex: true,
	srsItemPackageName:      true,
	srsItemPackageNameRegex: true,
	srsItemWIFISSID:         true,
	srsItemWIFIBSSID:        true,
}

// skipSRSItem reads and discards an item of a type that can't be matched by a
// DNS server.
func skipSRSItem(r varbin.Reader, itemType byte) (err error) {
	if srsStringsItems[itemType] {
		_, err = readSRSStrings(r)

		return err
	}

	switch itemType {
	case srsItemSourcePort, srsItemPort:
		_, err = readSRSUint16s(r)
	case srsItemNetworkType:
		var n uint64
		n, err = readSRSLen(r)
		if err == nil {
			_, err = io.CopyN(io.Discard, r, int64(n))
		}
	case srsItemNetworkIsExpensive, srsItemNetworkIsConstrained:
		// No value.
	case srsItemNetworkInterfaceAddress:
		err = skipSRSInterfaceAddresses(r)
	case srsItemDefaultInterfaceAddress:
		err = skipSRSPrefixes(r)
	default:
		err = fmt.Errorf("unknown item type %d", itemType)
	}

	return err
}

// skipSRSInterfaceAddresses reads and discards a map of the interface types to
// the lists of prefixes.
func skipSRSInterfaceAddresses(r varbin.Reader) (err error) {
	n, err := readSRSLen(r)
	if err != nil {
		return err
	}

	for range n {
		_, err = r.ReadByte()
		if err != nil {
			return err
		}

		err = skipSRSPrefixes(r)
		if err != nil {
			return err
		}
	}

	return nil
}

// skipSRSPrefixes reads and discards a list of prefixes.
func skipSRSPrefixes(r varbin.Reader) (err error) {
	n, err := readSRSLen(r)
	if err != nil {
		return err
	}

	for range n {
		_, err = readSRSAddr(r)
		if err != nil {
			return err
		}

		_, err = r.ReadByte()
		if err != nil {
			return err
		}
	}

	return nil
}

// readSRSLogicalRule reads a logical rule.
func readSRSLogicalRule(r varbin.Reader, depth int) (rule *logicalRule, err error) {
	mode, err := r.ReadByte()
	if err != nil {
		return nil, err
	}

	rule = &logicalRule{}
	switch mode {
	case 0:
		rule.and = true
	case 1:
		// Go on.
	default:
		return nil, fmt.Errorf("unknown logical mode %d", mode)
	}

	n, err := readSRSLen(r)
	if err != nil {
		return nil, err
	}

	for i := range n {
		var sub matcher
		sub, err = readSRSRule(r, depth+1)
		if err != nil {
			return nil, fmt.Errorf("logical rule at index %d: %w", i, err)
		}

		rule.rules = append(rule.rules, sub)
	}

	invert, err := r.ReadByte()
	if err != nil {
		return nil, err
	}

	rule.invert = invert != 0

	return rule, nil
}

// readSRSStrings reads a list of strings.
func readSRSStrings(r varbin.Reader) (strs []string, err error) {
	n, err := readSRSLen(r)
	if err != nil {
		return nil, err
	}

	strs = make([]string, 0, n)
	for range n {
		var l uint64
		l, err = readSRSLen(r)
		if err != nil {
			return nil, err
		}

		buf := make([]byte, l)
		_, err = io.ReadFull(r, buf)
		if err != nil {
			return nil, err
		}

		strs = append(strs, string(buf))
	}

	return strs, nil
}

// readSRSUint16s reads a list of big-endian uint16 values.
func readSRSUint16s(r varbin.Reader) (vals []uint16, err error) {
	n, err := readSRSLen(r)
	if err != nil {
		return nil, err
	}

	vals = make([]uint16, n)
	err = binary.Read(r, binary.BigEndian, vals)
	if err != nil {
		return nil, err
	}

	return vals, nil
}

// readSRSIPSet reads a set of IP ranges.
func readSRSIPSet(r varbin.Reader) (s *ipSet, err error) {
	version, err := r.ReadByte()
	if err != nil {
		return nil, err
	} else if version != 1 {
		return nil, fmt.Errorf("unsupported ip set version %d", version)
	}

	var n uint64
	err = binary.Read(r, binary.BigEndian, &n)
	if err != nil {
		return nil, err
	} else if n > maxSRSListLen {
		return nil, fmt.Errorf("ip set too long: %d", n)
	}

	ranges := make([]ipRange, 0, n)
	for range n {
		var from, to netip.Addr
		from, err = readSRSAddr(r)
		if err != nil {
			return nil, err
		}

		to, err = readSRSAddr(r)
		if err != nil {
			return nil, err
		}

		if from.Is4() != to.Is4() || from.Compare(to) > 0 {
			return nil, fmt.Errorf("bad ip range %s-%s", from, to)
		}

		ranges = append(ranges, ipRange{from: from, to: to})
	}

	return newIPSet(ranges), nil
}

// readSRSAddr reads an IP address prefixed with its length.
func readSRSAddr(r varbin.Reader) (addr netip.Addr, err error) {
	l, err := binary.ReadUvarint(r)
	if err != nil {
		return netip.Addr{}, err
	}

	switch l {
	case 4:
		var b [4]byte
		_, err = io.ReadFull(r, b[:])

		return netip.AddrFrom4(b), err
	case 16:
		var b [16]byte
		_, err = io.ReadFull(r, b[:])

		return netip.AddrFrom16(b).Unmap(), err
	default:
		return netip.Addr{}, fmt.Errorf("bad address length %d", l)
	}
}

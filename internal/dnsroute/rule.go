package dnsroute

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/miekg/dns"
	"github.com/sagernet/sing/common/domain"
)

// Metadata is the information about a DNS request the rules match.
type Metadata struct {
	// ClientIP is the address of the client.  It's invalid if unknown, for
	// example for the proactive cache refresh.
	ClientIP netip.Addr

	// Domain is the requested domain name in lower case and without the
	// trailing dot.
	Domain string

	// Network is the transport protocol of the request: tcp or udp.  It's
	// empty if unknown.
	Network string

	// QType is the type of the question.
	QType uint16
}

// NewMetadata returns the metadata for a request with the given question name,
// type, client address, and network.
func NewMetadata(name string, qtype uint16, client netip.Addr, network string) (m *Metadata) {
	return &Metadata{
		ClientIP: client.Unmap(),
		Domain:   strings.ToLower(strings.TrimSuffix(name, ".")),
		Network:  network,
		QType:    qtype,
	}
}

// matchState is the state of matching passed to the rules of a rule set.
type matchState struct {
	// ipCIDRMatchSource makes the ip_cidr items match the client address.
	ipCIDRMatchSource bool
}

// matcher is a compiled rule.
type matcher interface {
	// match returns true if the rule matches m.
	match(m *Metadata, st matchState) (ok bool)
}

// Group flags of the default rules.  The items within a group are combined
// with OR, and the groups with AND.
const (
	groupSource uint8 = 1 << iota
	groupDestination
)

// groupMatch is the result of matching the item groups.
type groupMatch struct {
	required  uint8
	satisfied uint8
}

// done returns true if all the required groups are satisfied.
func (g groupMatch) done() (ok bool) {
	return g.required&^g.satisfied == 0
}

// merge returns the union of g and other.
func (g groupMatch) merge(other groupMatch) (merged groupMatch) {
	return groupMatch{
		required:  g.required | other.required,
		satisfied: g.satisfied | other.satisfied,
	}
}

// item is a rule item.
type item interface {
	// matchItem returns true if the item matches m.
	matchItem(m *Metadata) (ok bool)
}

// defaultRule is a compiled default rule.
type defaultRule struct {
	// ipCIDR are the ip_cidr items, only used in rule sets.  It's nil if
	// there are none.
	ipCIDR *ipSet

	// items are the items combined with AND.
	items []item

	// source are the items matching the client address.
	source []item

	// destination are the items matching the domain name.
	destination []item

	// ruleSets are the rule sets referred to by the rule.
	ruleSets []*RuleSet

	// ipCIDRMatchSource is the rule_set_ip_cidr_match_source option.
	ipCIDRMatchSource bool

	// invert inverts the result of the rule.
	invert bool
}

// type check
var _ matcher = (*defaultRule)(nil)

// isEmpty returns true if r has no items, so it matches everything.
func (r *defaultRule) isEmpty() (ok bool) {
	return r.ipCIDR == nil &&
		len(r.items) == 0 &&
		len(r.source) == 0 &&
		len(r.destination) == 0 &&
		len(r.ruleSets) == 0
}

// match implements the [matcher] interface for *defaultRule.
func (r *defaultRule) match(m *Metadata, st matchState) (ok bool) {
	if r.isEmpty() {
		return !r.invert
	}

	groups, ok := r.evaluate(m, st)
	if ok {
		ok = r.matchRuleSets(m, groups)
	}

	return ok != r.invert
}

// evaluate matches the items of r against m.  ok is false if the items
// combined with AND don't match, or if r can't match without a response.
func (r *defaultRule) evaluate(m *Metadata, st matchState) (groups groupMatch, ok bool) {
	for _, it := range r.items {
		if !it.matchItem(m) {
			return groupMatch{}, false
		}
	}

	groups = r.evaluateSource(m, st)

	if len(r.destination) > 0 {
		groups.required |= groupDestination
		if matchAny(r.destination, m) {
			groups.satisfied |= groupDestination
		}
	} else if r.ipCIDR != nil && !st.ipCIDRMatchSource {
		// The ip_cidr items match the addresses in the response, which isn't
		// supported.
		return groupMatch{}, false
	}

	return groups, true
}

// evaluateSource matches the items of r matching the client address.
func (r *defaultRule) evaluateSource(m *Metadata, st matchState) (groups groupMatch) {
	ipCIDRSource := st.ipCIDRMatchSource && r.ipCIDR != nil
	if len(r.source) == 0 && !ipCIDRSource {
		return groupMatch{}
	}

	groups.required = groupSource
	if matchAny(r.source, m) || (ipCIDRSource && r.ipCIDR.contains(m.ClientIP)) {
		groups.satisfied = groupSource
	}

	return groups
}

// matchRuleSets returns true if the rule sets of r match m, given the result
// of matching the item groups of r.
func (r *defaultRule) matchRuleSets(m *Metadata, groups groupMatch) (ok bool) {
	if len(r.ruleSets) == 0 {
		return groups.done()
	}

	st := matchState{ipCIDRMatchSource: r.ipCIDRMatchSource}
	for _, rs := range r.ruleSets {
		rules := rs.matchers()
		if branch := mergeable(rules); branch != nil {
			// A rule set with a single default rule is merged with the outer
			// rule, as in sing-box.
			branchGroups, branchOK := branch.evaluate(m, st)
			if branchOK && groups.merge(branchGroups).done() {
				return true
			}

			continue
		}

		if groups.done() && matchAnyRule(rules, m, st) {
			return true
		}
	}

	return false
}

// mergeable returns the rule from rules if it can be merged with the outer
// rule, or nil.
func mergeable(rules []matcher) (r *defaultRule) {
	if len(rules) != 1 {
		return nil
	}

	r, ok := rules[0].(*defaultRule)
	if !ok || r.invert || len(r.ruleSets) > 0 {
		return nil
	}

	return r
}

// matchAny returns true if any of items matches m.
func matchAny(items []item, m *Metadata) (ok bool) {
	for _, it := range items {
		if it.matchItem(m) {
			return true
		}
	}

	return false
}

// matchAnyRule returns true if any of rules matches m.
func matchAnyRule(rules []matcher, m *Metadata, st matchState) (ok bool) {
	for _, r := range rules {
		if r.match(m, st) {
			return true
		}
	}

	return false
}

// logicalRule is a compiled logical rule.
type logicalRule struct {
	// rules are the subrules.
	rules []matcher

	// and is true for the and mode and false for the or one.
	and bool

	// invert inverts the result of the rule.
	invert bool
}

// type check
var _ matcher = (*logicalRule)(nil)

// match implements the [matcher] interface for *logicalRule.
func (r *logicalRule) match(m *Metadata, st matchState) (ok bool) {
	ok = r.and
	for _, sub := range r.rules {
		if sub.match(m, st) != r.and {
			ok = !r.and

			break
		}
	}

	return ok != r.invert
}

// maxLogicalDepth is the maximum nesting depth of the logical rules.
const maxLogicalDepth = 100

// compileHeadless compiles a rule of a rule set.
func compileHeadless(c *HeadlessRuleConfig, depth int) (m matcher, err error) {
	if c == nil {
		return nil, errors.ErrNoValue
	} else if depth > maxLogicalDepth {
		return nil, errors.Error("logical rule nested too deep")
	}

	switch c.Type {
	case "", RuleTypeDefault:
		return compileDefaultItems(&c.RuleItems, c.Invert)
	case RuleTypeLogical:
		lr := &logicalRule{invert: c.Invert}
		switch c.Mode {
		case LogicalModeAnd:
			lr.and = true
		case LogicalModeOr:
		default:
			return nil, fmt.Errorf("bad logical mode %q", c.Mode)
		}

		if len(c.Rules) == 0 {
			return nil, errors.Error("no rules in logical rule")
		}

		for i, sub := range c.Rules {
			var sm matcher
			sm, err = compileHeadless(sub, depth+1)
			if err != nil {
				return nil, fmt.Errorf("rules: at index %d: %w", i, err)
			}

			lr.rules = append(lr.rules, sm)
		}

		return lr, nil
	default:
		return nil, fmt.Errorf("bad rule type %q", c.Type)
	}
}

// compileDefaultItems compiles the items of a default rule.
func compileDefaultItems(c *RuleItems, invert bool) (r *defaultRule, err error) {
	r = &defaultRule{invert: invert}

	r.items, err = newAndItems(c)
	if err != nil {
		return nil, err
	}

	r.destination, err = newDomainItems(c.Domain, c.DomainSuffix, c.DomainKeyword, c.DomainRegex)
	if err != nil {
		return nil, err
	}

	if len(c.AdGuardDomain) > 0 {
		r.destination = append(r.destination, &adGuardItem{
			m: domain.NewAdGuardMatcher(c.AdGuardDomain),
		})
	}

	if len(c.SourceIPCIDR) > 0 {
		var set *ipSet
		set, err = parseIPSet(c.SourceIPCIDR)
		if err != nil {
			return nil, fmt.Errorf("source_ip_cidr: %w", err)
		}

		r.source = append(r.source, (*sourceIPItem)(set))
	}

	if c.SourceIPIsPrivate {
		r.source = append(r.source, privateSourceItem{})
	}

	if len(c.IPCIDR) > 0 {
		r.ipCIDR, err = parseIPSet(c.IPCIDR)
		if err != nil {
			return nil, fmt.Errorf("ip_cidr: %w", err)
		}
	}

	return r, nil
}

// newAndItems returns the items of c combined with AND.
func newAndItems(c *RuleItems) (items []item, err error) {
	if c.Unsupported {
		items = append(items, neverItem{})
	}

	if len(c.QueryType) > 0 {
		var qt queryTypeItem
		qt, err = newQueryTypeItem(c.QueryType)
		if err != nil {
			return nil, fmt.Errorf("query_type: %w", err)
		}

		items = append(items, qt)
	}

	if len(c.Network) > 0 {
		var n networkItem
		n, err = newNetworkItem(c.Network)
		if err != nil {
			return nil, fmt.Errorf("network: %w", err)
		}

		items = append(items, n)
	}

	return items, nil
}

// newDomainItems returns the items for the domain name rule items.
func newDomainItems(
	full []string,
	suffixes []string,
	keywords []string,
	regexes []string,
) (items []item, err error) {
	full = lowerAll(full)
	suffixes = lowerAll(suffixes)
	if slices.Contains(suffixes, "") || slices.Contains(full, "") {
		return nil, errors.Error("empty domain")
	}

	if len(full) > 0 || len(suffixes) > 0 {
		items = append(items, &domainItem{m: domain.NewMatcher(full, suffixes, false)})
	}

	if len(keywords) > 0 {
		items = append(items, keywordItem(lowerAll(keywords)))
	}

	if len(regexes) > 0 {
		var ri regexItem
		for _, s := range regexes {
			var re *regexp.Regexp
			re, err = regexp.Compile(s)
			if err != nil {
				return nil, fmt.Errorf("domain_regex: %w", err)
			}

			ri = append(ri, re)
		}

		items = append(items, ri)
	}

	return items, nil
}

// lowerAll returns the strings in lower case.
func lowerAll(strs []string) (lowered []string) {
	if len(strs) == 0 {
		return nil
	}

	lowered = make([]string, 0, len(strs))
	for _, s := range strs {
		lowered = append(lowered, strings.ToLower(s))
	}

	return lowered
}

// neverItem is an item that never matches.  It's used for the items that can't
// be matched by a DNS server.
type neverItem struct{}

// matchItem implements the [item] interface for neverItem.
func (neverItem) matchItem(_ *Metadata) (ok bool) { return false }

// queryTypeItem matches the type of the question.
type queryTypeItem []uint16

// newQueryTypeItem parses the query types.
func newQueryTypeItem(types []QueryType) (qt queryTypeItem, err error) {
	for _, t := range types {
		s := strings.TrimSpace(string(t))
		if t, ok := dns.StringToType[strings.ToUpper(s)]; ok {
			qt = append(qt, t)

			continue
		}

		var n uint64
		n, err = strconv.ParseUint(s, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("bad query type %q", s)
		}

		qt = append(qt, uint16(n))
	}

	return qt, nil
}

// matchItem implements the [item] interface for queryTypeItem.
func (qt queryTypeItem) matchItem(m *Metadata) (ok bool) {
	return slices.Contains(qt, m.QType)
}

// networkItem matches the transport protocol.
type networkItem []string

// newNetworkItem validates the networks.
func newNetworkItem(networks []string) (n networkItem, err error) {
	for _, s := range networks {
		s = strings.ToLower(s)
		if s != "tcp" && s != "udp" {
			return nil, fmt.Errorf("bad network %q", s)
		}

		n = append(n, s)
	}

	return n, nil
}

// matchItem implements the [item] interface for networkItem.
func (n networkItem) matchItem(m *Metadata) (ok bool) {
	return slices.Contains(n, m.Network)
}

// domainItem matches the full domain names and the suffixes.
type domainItem struct {
	m *domain.Matcher
}

// matchItem implements the [item] interface for *domainItem.
func (d *domainItem) matchItem(m *Metadata) (ok bool) {
	return m.Domain != "" && d.m.Match(m.Domain)
}

// adGuardItem matches the AdGuard-style domain rules.
type adGuardItem struct {
	m *domain.AdGuardMatcher
}

// matchItem implements the [item] interface for *adGuardItem.
func (a *adGuardItem) matchItem(m *Metadata) (ok bool) {
	return m.Domain != "" && a.m.Match(m.Domain)
}

// keywordItem matches the substrings of the domain name.
type keywordItem []string

// matchItem implements the [item] interface for keywordItem.
func (k keywordItem) matchItem(m *Metadata) (ok bool) {
	for _, s := range k {
		if strings.Contains(m.Domain, s) {
			return true
		}
	}

	return false
}

// regexItem matches the domain name with regular expressions.
type regexItem []*regexp.Regexp

// matchItem implements the [item] interface for regexItem.
func (r regexItem) matchItem(m *Metadata) (ok bool) {
	for _, re := range r {
		if re.MatchString(m.Domain) {
			return true
		}
	}

	return false
}

// sourceIPItem matches the client address.
type sourceIPItem ipSet

// matchItem implements the [item] interface for *sourceIPItem.
func (s *sourceIPItem) matchItem(m *Metadata) (ok bool) {
	return (*ipSet)(s).contains(m.ClientIP)
}

// privateSourceItem matches the clients with non-public addresses.
type privateSourceItem struct{}

// matchItem implements the [item] interface for privateSourceItem.
func (privateSourceItem) matchItem(m *Metadata) (ok bool) {
	ip := m.ClientIP

	return ip.IsValid() && !isPublicAddr(ip)
}

// isPublicAddr returns true if ip is a public address, the same as in sing-box.
func isPublicAddr(ip netip.Addr) (ok bool) {
	return !(ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsUnspecified())
}

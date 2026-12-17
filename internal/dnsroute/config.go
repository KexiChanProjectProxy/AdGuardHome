// Package dnsroute implements sing-box style DNS routing: the upstream groups,
// the rule sets, and the ordered rules that select an upstream group for a DNS
// request.
package dnsroute

import (
	"fmt"
	"slices"
	"time"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/timeutil"
)

// Config is the DNS routing configuration, the dns.routing object of the
// configuration file.
type Config struct {
	// UpstreamGroups are the named groups of upstream servers.
	UpstreamGroups []*UpstreamGroupConfig `yaml:"upstream_groups"`

	// RuleSets are the rule sets the rules refer to by tag.
	RuleSets []*RuleSetConfig `yaml:"rule_sets,omitempty"`

	// Rules are matched from top to bottom, and the first matching rule
	// decides the action for the request.
	Rules []*RuleConfig `yaml:"rules"`

	// Final is the tag of the upstream group used for the requests no rule
	// matches.  It must be set when routing is enabled.
	Final string `yaml:"final"`

	// GeoSite is the path to a GeoSite.dat file in the v2ray format, as used
	// by mihomo, for the geosite rule items.
	GeoSite string `yaml:"geosite,omitempty"`

	// GeoIP is the path to a GeoIP.dat file in the v2ray format, or to an
	// MMDB file, such as geoip.metadb or Country.mmdb, for the source_geoip
	// rule items.
	GeoIP string `yaml:"geoip,omitempty"`

	// Enabled defines if the DNS routing is used.  If true, it replaces the
	// upstream_dns and upstream_dns_file settings.
	Enabled bool `yaml:"enabled"`
}

// UpstreamGroupConfig is a named group of upstream servers.
type UpstreamGroupConfig struct {
	// Tag is the unique name of the group.
	Tag string `yaml:"tag"`

	// File, if set, is the path to a file with an upstream per line, in the
	// same format as upstream_dns_file.  The upstreams from it are appended to
	// Upstreams.
	File string `yaml:"upstreams_file,omitempty"`

	// Upstreams are the upstream servers, in the same format as upstream_dns,
	// including the [/domain/] syntax.
	Upstreams []string `yaml:"upstreams"`
}

// Rule set types.
const (
	RuleSetTypeInline = "inline"
	RuleSetTypeLocal  = "local"
	RuleSetTypeRemote = "remote"
)

// Rule set formats.
const (
	RuleSetFormatBinary = "binary"
	RuleSetFormatSource = "source"
)

// DefaultUpdateInterval is the default interval between the updates of a remote
// rule set.
const DefaultUpdateInterval = 24 * time.Hour

// RuleSetConfig is the configuration of a rule set.
type RuleSetConfig struct {
	// Tag is the unique name of the rule set.
	Tag string `yaml:"tag"`

	// Type is the type of the rule set: inline, local, or remote.
	Type string `yaml:"type"`

	// Format is the format of a local or remote rule set: binary for the
	// sing-box .srs files and source for the sing-box JSON ones.  If empty,
	// it's inferred from the file extension.
	Format string `yaml:"format,omitempty"`

	// Path is the path to the file of a local rule set.
	Path string `yaml:"path,omitempty"`

	// URL is the URL of a remote rule set.
	URL string `yaml:"url,omitempty"`

	// Rules are the rules of an inline rule set.
	Rules []*HeadlessRuleConfig `yaml:"rules,omitempty"`

	// UpdateInterval is the interval between the updates of a remote rule
	// set.  If zero, [DefaultUpdateInterval] is used.
	UpdateInterval timeutil.Duration `yaml:"update_interval,omitempty"`
}

// Rule types.
const (
	RuleTypeDefault = "default"
	RuleTypeLogical = "logical"
)

// Logical rule modes.
const (
	LogicalModeAnd = "and"
	LogicalModeOr  = "or"
)

// Rule actions.
const (
	// ActionRoute sends the request to the upstream group of the rule.
	ActionRoute = "route"

	// ActionReject responds to the request with REFUSED.
	ActionReject = "reject"
)

// HeadlessRuleConfig is a rule of a rule set, the same as a sing-box headless
// rule.
type HeadlessRuleConfig struct {
	// Type is either default or logical.  If empty, it's default.
	Type string `yaml:"type,omitempty" json:"type,omitempty"`

	// Mode is the mode of a logical rule: and or or.
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`

	// Rules are the subrules of a logical rule.
	Rules []*HeadlessRuleConfig `yaml:"rules,omitempty" json:"rules,omitempty"`

	// RuleItems are the items of a default rule.
	RuleItems `yaml:",inline"`

	// Invert inverts the result of the rule.
	Invert bool `yaml:"invert,omitempty" json:"invert,omitempty"`
}

// RuleItems are the items of a default rule.  They're combined as in sing-box:
//
//	(domain || domain_suffix || domain_keyword || domain_regex ||
//	 adguard_domain || geosite) &&
//	(source_ip_cidr || source_ip_is_private || source_geoip) &&
//	query_type && network
type RuleItems struct {
	// QueryType are the query types, either the names, such as AAAA, or the
	// numbers.
	QueryType Listable[QueryType] `yaml:"query_type,omitempty" json:"query_type,omitempty"`

	// Network are the transport protocols of the request: tcp or udp.
	Network Listable[string] `yaml:"network,omitempty" json:"network,omitempty"`

	// Domain are the full domain names.
	Domain Listable[string] `yaml:"domain,omitempty" json:"domain,omitempty"`

	// DomainSuffix are the domain suffixes.  A suffix without the leading dot
	// matches the domain itself and its subdomains.
	DomainSuffix Listable[string] `yaml:"domain_suffix,omitempty" json:"domain_suffix,omitempty"`

	// DomainKeyword are the substrings of the domain name.
	DomainKeyword Listable[string] `yaml:"domain_keyword,omitempty" json:"domain_keyword,omitempty"`

	// DomainRegex are the regular expressions for the domain name.
	DomainRegex Listable[string] `yaml:"domain_regex,omitempty" json:"domain_regex,omitempty"`

	// SourceIPCIDR are the IP addresses and networks of the client.
	SourceIPCIDR Listable[string] `yaml:"source_ip_cidr,omitempty" json:"source_ip_cidr,omitempty"`

	// IPCIDR are the IP addresses and networks.  Since the responses aren't
	// matched, they only match the client address in a rule set referred to
	// by a rule with rule_set_ip_cidr_match_source, and aren't allowed in the
	// routing rules themselves.
	IPCIDR Listable[string] `yaml:"ip_cidr,omitempty" json:"ip_cidr,omitempty"`

	// AdGuardDomain are the AdGuard-style domain rules.  As in sing-box,
	// they're not supported in the source format of the rule set files.
	AdGuardDomain Listable[string] `yaml:"adguard_domain,omitempty" json:"-"`

	// SourceIPIsPrivate matches the clients with non-public IP addresses.
	SourceIPIsPrivate bool `yaml:"source_ip_is_private,omitempty" json:"source_ip_is_private,omitempty"`

	// Unsupported is true if the rule has items that can't be matched by a
	// DNS server, such as process_name.  Such items never match, as in
	// sing-box when the information is unavailable.
	Unsupported bool `yaml:"-" json:"-"`
}

// RuleConfig is a DNS routing rule.  It has the items of [RuleItems] and the
// ones referring to the rule sets and the geo databases.
type RuleConfig struct {
	// Type is either default or logical.  If empty, it's default.
	Type string `yaml:"type,omitempty"`

	// Mode is the mode of a logical rule: and or or.
	Mode string `yaml:"mode,omitempty"`

	// Rules are the subrules of a logical rule.  They can't have actions.
	Rules []*RuleConfig `yaml:"rules,omitempty"`

	// RuleSet are the tags of the rule sets.  A rule set with a single
	// default rule is merged with the items of the rule, as in sing-box.
	RuleSet Listable[string] `yaml:"rule_set,omitempty"`

	// GeoSite are the codes of the GeoSite lists in the mihomo format:
	// list[@attr]..., optionally prefixed with ! to negate the match.
	GeoSite Listable[string] `yaml:"geosite,omitempty"`

	// SourceGeoIP are the country codes of the client address, optionally
	// prefixed with ! to negate the match.
	SourceGeoIP Listable[string] `yaml:"source_geoip,omitempty"`

	// RuleItems are the common rule items.
	RuleItems `yaml:",inline"`

	// Action is the action of the rule: route or reject.  If empty, it's
	// route.
	Action string `yaml:"action,omitempty"`

	// Upstream is the tag of the upstream group for the route action.
	Upstream string `yaml:"upstream,omitempty"`

	// Invert inverts the result of the rule.
	Invert bool `yaml:"invert,omitempty"`

	// RuleSetIPCIDRMatchSource makes the ip_cidr items of the rule sets match
	// the client address.
	RuleSetIPCIDRMatchSource bool `yaml:"rule_set_ip_cidr_match_source,omitempty"`
}

// Validate returns an error if c is invalid.  It doesn't check the upstreams
// and the files.  c must not be nil.
func (c *Config) Validate() (err error) {
	if !c.Enabled {
		return nil
	}

	groups, errs := validateGroups(c.UpstreamGroups)
	if c.Final == "" {
		errs = append(errs, errors.Error("final: empty upstream group tag"))
	} else if !groups[c.Final] {
		errs = append(errs, fmt.Errorf("final: upstream group %q not found", c.Final))
	}

	ruleSets := map[string]bool{}
	for i, rs := range c.RuleSets {
		err = rs.validate()
		if err == nil && ruleSets[rs.Tag] {
			err = fmt.Errorf("duplicate tag %q", rs.Tag)
		}

		if err != nil {
			errs = append(errs, fmt.Errorf("rule_sets: at index %d: %w", i, err))

			continue
		}

		ruleSets[rs.Tag] = true
	}

	for i, r := range c.Rules {
		err = r.validate(groups, ruleSets, true)
		if err != nil {
			errs = append(errs, fmt.Errorf("rules: at index %d: %w", i, err))
		}
	}

	return errors.Join(errs...)
}

// validateGroups returns the set of the tags of groups and the validation
// errors.
func validateGroups(groups []*UpstreamGroupConfig) (tags map[string]bool, errs []error) {
	tags = map[string]bool{}
	for i, g := range groups {
		var err error
		switch {
		case g == nil:
			err = errors.ErrNoValue
		case g.Tag == "":
			err = errors.Error("empty tag")
		case tags[g.Tag]:
			err = fmt.Errorf("duplicate tag %q", g.Tag)
		case len(g.Upstreams) == 0 && g.File == "":
			err = fmt.Errorf("group %q: no upstreams", g.Tag)
		default:
			tags[g.Tag] = true
		}

		if err != nil {
			errs = append(errs, fmt.Errorf("upstream_groups: at index %d: %w", i, err))
		}
	}

	return tags, errs
}

// validate returns an error if c is invalid.
func (c *RuleSetConfig) validate() (err error) {
	if c == nil {
		return errors.ErrNoValue
	} else if c.Tag == "" {
		return errors.Error("empty tag")
	}

	err = c.validateSource()
	if err != nil {
		return fmt.Errorf("rule set %q: %w", c.Tag, err)
	}

	return nil
}

// validateSource returns an error if the source of the rules of c is invalid.
func (c *RuleSetConfig) validateSource() (err error) {
	switch c.Type {
	case RuleSetTypeInline:
		if len(c.Rules) == 0 {
			return errors.Error("no rules")
		}

		for i, r := range c.Rules {
			if _, err = compileHeadless(r, 0); err != nil {
				return fmt.Errorf("rule at index %d: %w", i, err)
			}
		}

		return nil
	case RuleSetTypeLocal:
		if c.Path == "" {
			return errors.Error("empty path")
		}
	case RuleSetTypeRemote:
		if c.URL == "" {
			return errors.Error("empty url")
		}
	default:
		return fmt.Errorf("bad type %q", c.Type)
	}

	_, err = c.format()

	return err
}

// validate returns an error if c is invalid.  isTop is true for the top-level
// rules, which must have an action.
func (c *RuleConfig) validate(groups, ruleSets map[string]bool, isTop bool) (err error) {
	err = c.validateRefs(groups, ruleSets, isTop)
	if err != nil {
		return err
	}

	switch c.Type {
	case "", RuleTypeDefault:
		if len(c.Rules) > 0 {
			return errors.Error("rules are only allowed in logical rules")
		}

		// Check the items without the geo databases and the rule sets, which
		// are loaded later.
		_, err = compileDefaultItems(&c.RuleItems, c.Invert)

		return err
	case RuleTypeLogical:
		return c.validateLogical(groups, ruleSets)
	default:
		return fmt.Errorf("bad rule type %q", c.Type)
	}
}

// validateRefs returns an error if c is nil, or if the rule sets or the action
// of c are invalid.
func (c *RuleConfig) validateRefs(groups, ruleSets map[string]bool, isTop bool) (err error) {
	if c == nil {
		return errors.ErrNoValue
	} else if len(c.IPCIDR) > 0 {
		return errors.Error("ip_cidr: matching the response addresses isn't supported; " +
			"use source_ip_cidr")
	}

	if i := slices.IndexFunc(c.RuleSet, func(tag string) (ok bool) { return !ruleSets[tag] }); i >= 0 {
		return fmt.Errorf("rule set %q not found", c.RuleSet[i])
	}

	if isTop {
		return c.validateAction(groups)
	} else if c.Action != "" || c.Upstream != "" {
		return errors.Error("subrules of logical rules can't have an action")
	}

	return nil
}

// validateAction returns an error if the action of a top-level rule is
// invalid.
func (c *RuleConfig) validateAction(groups map[string]bool) (err error) {
	switch c.Action {
	case "", ActionRoute:
		if c.Upstream == "" {
			return errors.Error("empty upstream group tag")
		} else if !groups[c.Upstream] {
			return fmt.Errorf("upstream group %q not found", c.Upstream)
		}

		return nil
	case ActionReject:
		if c.Upstream != "" {
			return errors.Error("upstream group is set for the reject action")
		}

		return nil
	default:
		return fmt.Errorf("bad action %q", c.Action)
	}
}

// validateLogical returns an error if the logical rule c is invalid.
func (c *RuleConfig) validateLogical(groups, ruleSets map[string]bool) (err error) {
	if c.Mode != LogicalModeAnd && c.Mode != LogicalModeOr {
		return fmt.Errorf("bad logical mode %q", c.Mode)
	} else if len(c.Rules) == 0 {
		return errors.Error("no rules in logical rule")
	}

	for i, sub := range c.Rules {
		err = sub.validate(groups, ruleSets, false)
		if err != nil {
			return fmt.Errorf("rules: at index %d: %w", i, err)
		}
	}

	return nil
}

// format returns the format of the rule set file.
func (c *RuleSetConfig) format() (f string, err error) {
	if c.Format != "" {
		if !slices.Contains([]string{RuleSetFormatBinary, RuleSetFormatSource}, c.Format) {
			return "", fmt.Errorf("bad format %q", c.Format)
		}

		return c.Format, nil
	}

	name := c.Path
	if c.Type == RuleSetTypeRemote {
		name = urlBase(c.URL)
	}

	switch {
	case hasSuffixFold(name, ".srs"):
		return RuleSetFormatBinary, nil
	case hasSuffixFold(name, ".json"):
		return RuleSetFormatSource, nil
	default:
		return "", errors.Error("can't infer format from file name; set format")
	}
}

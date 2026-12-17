package dnsroute

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/AdguardTeam/golibs/errors"
)

// sourceRuleSet is a sing-box rule set in the source (JSON) format.
type sourceRuleSet struct {
	Rules   []json.RawMessage `json:"rules"`
	Version int               `json:"version"`
}

// supportedSourceKeys are the keys of the headless rules that are matched.
var supportedSourceKeys = map[string]bool{
	"type":                 true,
	"mode":                 true,
	"rules":                true,
	"query_type":           true,
	"network":              true,
	"domain":               true,
	"domain_suffix":        true,
	"domain_keyword":       true,
	"domain_regex":         true,
	"source_ip_cidr":       true,
	"ip_cidr":              true,
	"source_ip_is_private": true,
	"invert":               true,
}

// readSource reads the rules from a sing-box rule set in the source format.
func readSource(r io.Reader) (rules []matcher, err error) {
	var rs sourceRuleSet
	err = json.NewDecoder(r).Decode(&rs)
	if err != nil {
		return nil, fmt.Errorf("decoding json: %w", err)
	} else if rs.Version > srsMaxVersion {
		return nil, fmt.Errorf("unsupported rule set version %d", rs.Version)
	}

	for i, raw := range rs.Rules {
		var c *HeadlessRuleConfig
		c, err = parseSourceRule(raw, 0)
		if err != nil {
			return nil, fmt.Errorf("rule at index %d: %w", i, err)
		}

		var m matcher
		m, err = compileHeadless(c, 0)
		if err != nil {
			return nil, fmt.Errorf("rule at index %d: %w", i, err)
		}

		rules = append(rules, m)
	}

	return rules, nil
}

// parseSourceRule parses a headless rule in the source format, marking the
// rules with the items that can't be matched by a DNS server as unsupported.
func parseSourceRule(raw json.RawMessage, depth int) (c *HeadlessRuleConfig, err error) {
	if depth > maxLogicalDepth {
		return nil, errors.Error("logical rule nested too deep")
	}

	var fields map[string]json.RawMessage
	err = json.Unmarshal(raw, &fields)
	if err != nil {
		return nil, err
	}

	subRules := fields["rules"]
	delete(fields, "rules")

	c = &HeadlessRuleConfig{}
	err = json.Unmarshal(raw, c)
	if err != nil {
		return nil, err
	}

	c.Rules = nil
	for k := range fields {
		if !supportedSourceKeys[k] {
			c.Unsupported = true
		}
	}

	if c.Type != RuleTypeLogical {
		return c, nil
	}

	var subs []json.RawMessage
	err = json.Unmarshal(subRules, &subs)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}

	for i, sub := range subs {
		var sc *HeadlessRuleConfig
		sc, err = parseSourceRule(sub, depth+1)
		if err != nil {
			return nil, fmt.Errorf("rules: at index %d: %w", i, err)
		}

		c.Rules = append(c.Rules, sc)
	}

	return c, nil
}

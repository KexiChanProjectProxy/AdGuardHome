package dnsroute

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	yaml "go.yaml.in/yaml/v4"
	"google.golang.org/protobuf/encoding/protowire"
)

// testTimeout is the common timeout for tests.
const testTimeout = 5 * time.Second

// newMeta is a helper that returns the metadata for an A request from client
// over UDP.
func newMeta(name, client string) (m *Metadata) {
	var ip netip.Addr
	if client != "" {
		ip = netip.MustParseAddr(client)
	}

	return NewMetadata(name+".", dns.TypeA, ip, "udp")
}

// loadRules is a helper that loads the rule set file from testdata.
func loadRules(t *testing.T, name, format string) (rules []matcher) {
	t.Helper()

	rules, err := readRuleSetFile(filepath.Join("testdata", name), format)
	require.NoError(t, err)

	return rules
}

func TestRuleSet_formats(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		meta   *Metadata
		name   string
		file   string
		st     matchState
		wantOK bool
	}{{
		name:   "exact",
		file:   "domains",
		meta:   newMeta("exact.example", ""),
		wantOK: true,
	}, {
		name:   "exact_subdomain",
		file:   "domains",
		meta:   newMeta("sub.exact.example", ""),
		wantOK: false,
	}, {
		name:   "suffix_itself",
		file:   "domains",
		meta:   newMeta("suffix.example", ""),
		wantOK: true,
	}, {
		name:   "suffix_subdomain",
		file:   "domains",
		meta:   newMeta("a.b.SUFFIX.example", ""),
		wantOK: true,
	}, {
		name:   "suffix_not_label",
		file:   "domains",
		meta:   newMeta("notsuffix.example", ""),
		wantOK: false,
	}, {
		name:   "dot_suffix_itself",
		file:   "domains",
		meta:   newMeta("dotonly.example", ""),
		wantOK: false,
	}, {
		name:   "dot_suffix_subdomain",
		file:   "domains",
		meta:   newMeta("a.dotonly.example", ""),
		wantOK: true,
	}, {
		name:   "keyword",
		file:   "domains",
		meta:   newMeta("my-keyword-host.test", ""),
		wantOK: true,
	}, {
		name:   "regex",
		file:   "domains",
		meta:   newMeta("re42.example", ""),
		wantOK: true,
	}, {
		name:   "regex_mismatch",
		file:   "domains",
		meta:   newMeta("rex.example", ""),
		wantOK: false,
	}, {
		name:   "ip_cidr_response_unsupported",
		file:   "ips",
		meta:   newMeta("any.example", "10.1.2.3"),
		wantOK: false,
	}, {
		name:   "ip_cidr_match_source",
		file:   "ips",
		meta:   newMeta("any.example", "10.1.2.3"),
		st:     matchState{ipCIDRMatchSource: true},
		wantOK: true,
	}, {
		name:   "ip_cidr_match_source_v6",
		file:   "ips",
		meta:   newMeta("any.example", "2001:db8::1"),
		st:     matchState{ipCIDRMatchSource: true},
		wantOK: true,
	}, {
		name:   "ip_cidr_match_source_single",
		file:   "ips",
		meta:   newMeta("any.example", "::ffff:192.0.2.1"),
		st:     matchState{ipCIDRMatchSource: true},
		wantOK: true,
	}, {
		name:   "ip_cidr_match_source_mismatch",
		file:   "ips",
		meta:   newMeta("any.example", "192.0.2.2"),
		st:     matchState{ipCIDRMatchSource: true},
		wantOK: false,
	}, {
		name:   "query_type_mismatch",
		file:   "mixed",
		meta:   newMeta("aaaa-only.example", ""),
		wantOK: false,
	}, {
		name:   "query_type",
		file:   "mixed",
		meta:   NewMetadata("aaaa-only.example.", dns.TypeAAAA, netip.Addr{}, "udp"),
		wantOK: true,
	}, {
		name:   "query_type_number",
		file:   "mixed",
		meta:   NewMetadata("aaaa-only.example.", dns.TypeHTTPS, netip.Addr{}, "udp"),
		wantOK: true,
	}, {
		name:   "unsupported_item",
		file:   "mixed",
		meta:   newMeta("process.example", ""),
		wantOK: false,
	}, {
		name:   "unsupported_ports",
		file:   "mixed",
		meta:   newMeta("withport.example", ""),
		wantOK: false,
	}, {
		name:   "logical_and",
		file:   "mixed",
		meta:   newMeta("logical.example", "192.168.1.1"),
		wantOK: true,
	}, {
		name:   "logical_and_mismatch",
		file:   "mixed",
		meta:   newMeta("logical.example", "10.0.0.1"),
		wantOK: false,
	}, {
		name:   "inverted_other",
		file:   "inverted",
		meta:   newMeta("unrelated.example", ""),
		wantOK: true,
	}, {
		name:   "inverted_udp",
		file:   "inverted",
		meta:   newMeta("inverted.example", ""),
		wantOK: true,
	}, {
		name:   "inverted_tcp",
		file:   "inverted",
		meta:   NewMetadata("inverted.example.", dns.TypeA, netip.Addr{}, "tcp"),
		wantOK: false,
	}, {
		name:   "tail",
		file:   "mixed",
		meta:   NewMetadata("tail.example.", dns.TypeA, netip.Addr{}, "tcp"),
		wantOK: true,
	}}

	for _, tc := range testCases {
		for _, format := range []string{RuleSetFormatBinary, RuleSetFormatSource} {
			ext := ".srs"
			if format == RuleSetFormatSource {
				ext = ".json"
			}

			t.Run(tc.name+"_"+format, func(t *testing.T) {
				t.Parallel()

				rules := loadRules(t, tc.file+ext, format)
				assert.Equal(t, tc.wantOK, matchAnyRule(rules, tc.meta, tc.st))
			})
		}
	}
}

func TestRuleSet_adGuard(t *testing.T) {
	t.Parallel()

	rules := loadRules(t, "adguard.srs", RuleSetFormatBinary)

	assert.True(t, matchAnyRule(rules, newMeta("adguard.example", ""), matchState{}))
	assert.True(t, matchAnyRule(rules, newMeta("a.adguard.example", ""), matchState{}))
	assert.True(t, matchAnyRule(rules, newMeta("exact-adguard.example", ""), matchState{}))
	assert.False(t, matchAnyRule(rules, newMeta("other.example", ""), matchState{}))
}

func TestReadSRS_bad(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("testdata", "mixed.srs"))
	require.NoError(t, err)

	for i := range len(data) {
		_, err = readRuleSet(bytes.NewReader(data[:i]), RuleSetFormatBinary)
		assert.Error(t, err, "truncated at %d", i)
	}
}

// testConfigYAML is the routing configuration used in the router tests.
const testConfigYAML = `
enabled: true
upstream_groups:
  - tag: direct
    upstreams: [1.1.1.1]
  - tag: proxy
    upstreams: [8.8.8.8]
  - tag: lan
    upstreams: [192.168.0.1]
  - tag: final
    upstreams: [9.9.9.9]
rule_sets:
  - tag: domains
    type: local
    path: testdata/domains.srs
  - tag: ips
    type: local
    format: source
    path: testdata/ips.json
  - tag: inline
    type: inline
    rules:
      - domain_suffix: inline.example
rules:
  - query_type: [ANY]
    action: reject
  - domain: first.example
    upstream: lan
  - domain_suffix: first.example
    upstream: proxy
  - rule_set: domains
    source_ip_cidr: 172.16.0.0/12
    upstream: lan
  - rule_set: [domains]
    domain_suffix: merged.example
    upstream: direct
  - rule_set: ips
    rule_set_ip_cidr_match_source: true
    upstream: lan
  - type: logical
    mode: and
    invert: true
    rules:
      - rule_set: inline
      - network: tcp
    upstream: final
  - rule_set: inline
    upstream: proxy
final: final
`

// newTestRouter is a helper that returns a router for the YAML configuration.
func newTestRouter(t *testing.T, confYAML, cacheDir string) (r *Router) {
	t.Helper()

	conf := &Config{}
	require.NoError(t, yaml.Unmarshal([]byte(confYAML), conf))

	r, err := NewRouter(testutil.ContextWithTimeout(t, testTimeout), &RouterConfig{
		Logger:     slogutil.NewDiscardLogger(),
		Config:     conf,
		HTTPClient: http.DefaultClient,
		CacheDir:   cacheDir,
	})
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, r.Close)

	return r
}

func TestRouter_Match(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t, testConfigYAML, "")

	testCases := []struct {
		meta     *Metadata
		name     string
		wantUps  string
		wantRule int
		reject   bool
	}{{
		name:     "reject",
		meta:     NewMetadata("first.example.", dns.TypeANY, netip.Addr{}, "udp"),
		wantRule: 0,
		reject:   true,
	}, {
		name:     "top_down_first",
		meta:     newMeta("first.example", ""),
		wantUps:  "lan",
		wantRule: 1,
	}, {
		name:     "top_down_second",
		meta:     newMeta("sub.first.example", ""),
		wantUps:  "proxy",
		wantRule: 2,
	}, {
		name:     "merged_source_and_rule_set_domain",
		meta:     newMeta("exact.example", "172.16.1.1"),
		wantUps:  "lan",
		wantRule: 3,
	}, {
		name:     "merged_rule_set_domain_only",
		meta:     newMeta("exact.example", "10.10.10.10"),
		wantUps:  "direct",
		wantRule: 4,
	}, {
		name:     "merged_outer_domain",
		meta:     newMeta("merged.example", "203.0.113.1"),
		wantUps:  "direct",
		wantRule: 4,
	}, {
		name:     "ip_cidr_match_source",
		meta:     newMeta("other.example", "10.1.1.1"),
		wantUps:  "lan",
		wantRule: 5,
	}, {
		name:     "logical_inverted",
		meta:     newMeta("unrelated.example", ""),
		wantUps:  "final",
		wantRule: 6,
	}, {
		name:     "inline",
		meta:     NewMetadata("a.inline.example.", dns.TypeA, netip.Addr{}, "tcp"),
		wantUps:  "proxy",
		wantRule: 7,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res := r.Match(tc.meta)
			assert.Equal(t, tc.wantUps, res.Upstream)
			assert.Equal(t, tc.wantRule, res.RuleIndex)
			assert.Equal(t, tc.reject, res.Reject)
		})
	}
}

func TestRouter_final(t *testing.T) {
	t.Parallel()

	r := newTestRouter(t, `
enabled: true
upstream_groups:
  - tag: a
    upstreams: [1.1.1.1]
  - tag: b
    upstreams: [8.8.8.8]
rules:
  - domain_suffix: a.example
    upstream: a
final: b
`, "")

	res := r.Match(newMeta("x.a.example", ""))
	assert.Equal(t, Result{Upstream: "a", RuleIndex: 0}, res)

	res = r.Match(newMeta("other.example", ""))
	assert.Equal(t, Result{Upstream: "b", RuleIndex: -1}, res)
}

func TestConfig_Validate(t *testing.T) {
	t.Parallel()

	const groups = `
enabled: true
upstream_groups:
  - tag: a
    upstreams: [1.1.1.1]
final: a
`

	testCases := []struct {
		name       string
		conf       string
		wantErrMsg string
	}{{
		name:       "no_final",
		conf:       "enabled: true\nupstream_groups: [{tag: a, upstreams: [1.1.1.1]}]",
		wantErrMsg: "final: empty upstream group tag",
	}, {
		name:       "unknown_final",
		conf:       "enabled: true\nupstream_groups: [{tag: a, upstreams: [1.1.1.1]}]\nfinal: b",
		wantErrMsg: `final: upstream group "b" not found`,
	}, {
		name:       "unknown_upstream",
		conf:       groups + "rules: [{domain: x, upstream: b}]",
		wantErrMsg: `rules: at index 0: upstream group "b" not found`,
	}, {
		name:       "unknown_rule_set",
		conf:       groups + "rules: [{rule_set: x, upstream: a}]",
		wantErrMsg: `rules: at index 0: rule set "x" not found`,
	}, {
		name: "response_ip_cidr",
		conf: groups + "rules: [{ip_cidr: 1.1.1.1, upstream: a}]",
		wantErrMsg: "rules: at index 0: ip_cidr: matching the response addresses " +
			"isn't supported; use source_ip_cidr",
	}, {
		name:       "bad_query_type",
		conf:       groups + "rules: [{query_type: NOPE, upstream: a}]",
		wantErrMsg: `rules: at index 0: query_type: bad query type "NOPE"`,
	}, {
		name:       "bad_action",
		conf:       groups + "rules: [{domain: x, action: drop}]",
		wantErrMsg: `rules: at index 0: bad action "drop"`,
	}, {
		name:       "sub_rule_action",
		conf:       groups + "rules: [{type: logical, mode: or, rules: [{domain: x, upstream: a}], upstream: a}]",
		wantErrMsg: "rules: at index 0: rules: at index 0: subrules of logical rules can't have an action",
	}, {
		name:       "format_unknown",
		conf:       groups + "rule_sets: [{tag: x, type: local, path: /a/b}]",
		wantErrMsg: `rule_sets: at index 0: rule set "x": can't infer format from file name; set format`,
	}, {
		name:       "remote_format_query",
		conf:       groups + "rule_sets: [{tag: x, type: remote, url: 'https://h/x.srs?a=b'}]",
		wantErrMsg: "",
	}, {
		name:       "disabled",
		conf:       "enabled: false",
		wantErrMsg: "",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			conf := &Config{}
			require.NoError(t, yaml.Unmarshal([]byte(tc.conf), conf))

			testutil.AssertErrorMsg(t, tc.wantErrMsg, conf.Validate())
		})
	}
}

func TestRouter_remoteRuleSet(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("testdata", "domains.srs"))
	require.NoError(t, err)

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)

	confYAML := `
enabled: true
upstream_groups:
  - tag: a
    upstreams: [1.1.1.1]
  - tag: b
    upstreams: [8.8.8.8]
rule_sets:
  - tag: remote
    type: remote
    url: ` + srv.URL + `/domains.srs
rules:
  - rule_set: remote
    upstream: a
final: b
`

	cacheDir := t.TempDir()
	r := newTestRouter(t, confYAML, cacheDir)

	// Not downloaded yet.
	assert.Equal(t, "b", r.Match(newMeta("exact.example", "")).Upstream)

	r.Start(testutil.ContextWithTimeout(t, testTimeout))
	require.Eventually(t, func() (ok bool) {
		return r.Match(newMeta("exact.example", "")).Upstream == "a"
	}, testTimeout, 10*time.Millisecond)

	r.Stop()
	require.Equal(t, int32(1), requests.Load())

	// The new router uses the cached copy and doesn't download it again,
	// since it's fresh.
	r2 := newTestRouter(t, confYAML, cacheDir)
	assert.Equal(t, "a", r2.Match(newMeta("exact.example", "")).Upstream)

	r2.Start(testutil.ContextWithTimeout(t, testTimeout))
	r2.Stop()
	assert.Equal(t, int32(1), requests.Load())
}

func TestRuleSet_nextUpdate(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rs := &RuleSet{
		conf:      &RuleSetConfig{UpdateInterval: timeutil.Duration(time.Hour)},
		cachePath: filepath.Join(dir, "x.srs"),
	}

	assert.Zero(t, rs.nextUpdate())

	require.NoError(t, os.WriteFile(rs.cachePath, nil, 0o600))
	assert.InDelta(t, time.Hour, rs.nextUpdate(), float64(time.Minute))

	old := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(rs.cachePath, old, old))
	assert.Zero(t, rs.nextUpdate())
}

// appendGeoEntry appends a GeoSite or GeoIP entry to the list in b.
func appendGeoEntry(b, entry []byte) (res []byte) {
	b = protowire.AppendTag(b, 1, protowire.BytesType)

	return protowire.AppendBytes(b, entry)
}

// newGeoSiteDomain returns an encoded Domain message.
func newGeoSiteDomain(typ uint64, value string, attrs ...string) (b []byte) {
	b = protowire.AppendTag(b, 1, protowire.VarintType)
	b = protowire.AppendVarint(b, typ)
	b = protowire.AppendTag(b, 2, protowire.BytesType)
	b = protowire.AppendString(b, value)
	for _, a := range attrs {
		var attr []byte
		attr = protowire.AppendTag(attr, 1, protowire.BytesType)
		attr = protowire.AppendString(attr, a)
		attr = protowire.AppendTag(attr, 2, protowire.VarintType)
		attr = protowire.AppendVarint(attr, 1)

		b = protowire.AppendTag(b, 3, protowire.BytesType)
		b = protowire.AppendBytes(b, attr)
	}

	return b
}

// newGeoSite returns an encoded GeoSite message.
func newGeoSite(code string, domains ...[]byte) (b []byte) {
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendString(b, code)
	for _, d := range domains {
		b = protowire.AppendTag(b, 2, protowire.BytesType)
		b = protowire.AppendBytes(b, d)
	}

	return b
}

// newGeoIP returns an encoded GeoIP message.
func newGeoIP(code string, reverse bool, prefixes ...string) (b []byte) {
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendString(b, code)
	for _, s := range prefixes {
		p := netip.MustParsePrefix(s)

		var cidr []byte
		cidr = protowire.AppendTag(cidr, 1, protowire.BytesType)
		cidr = protowire.AppendBytes(cidr, p.Addr().AsSlice())
		cidr = protowire.AppendTag(cidr, 2, protowire.VarintType)
		cidr = protowire.AppendVarint(cidr, uint64(p.Bits()))

		b = protowire.AppendTag(b, 2, protowire.BytesType)
		b = protowire.AppendBytes(b, cidr)
	}

	if reverse {
		b = protowire.AppendTag(b, 3, protowire.VarintType)
		b = protowire.AppendVarint(b, 1)
	}

	return b
}

func TestRouter_geoData(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	var site []byte
	site = appendGeoEntry(site, newGeoSite(
		"CN",
		newGeoSiteDomain(geoDomainDomain, "cn-suffix.example"),
		newGeoSiteDomain(geoDomainFull, "cn-full.example"),
		newGeoSiteDomain(geoDomainPlain, "cnkeyword"),
		newGeoSiteDomain(geoDomainRegex, `^cn\d+\.example$`),
		newGeoSiteDomain(geoDomainDomain, "ads.cn-suffix.example", "ads"),
	))
	site = appendGeoEntry(site, newGeoSite("empty"))

	var ip []byte
	ip = appendGeoEntry(ip, newGeoIP("cn", false, "1.0.1.0/24", "2400:3200::/32"))
	ip = appendGeoEntry(ip, newGeoIP("notcn", true, "1.0.1.0/24"))

	sitePath := filepath.Join(dir, "GeoSite.dat")
	ipPath := filepath.Join(dir, "GeoIP.dat")
	require.NoError(t, os.WriteFile(sitePath, site, 0o600))
	require.NoError(t, os.WriteFile(ipPath, ip, 0o600))

	r := newTestRouter(t, `
enabled: true
geosite: `+sitePath+`
geoip: `+ipPath+`
upstream_groups:
  - tag: ads
    upstreams: [1.1.1.1]
  - tag: cn
    upstreams: [1.1.1.1]
  - tag: cnclient
    upstreams: [1.1.1.1]
  - tag: empty
    upstreams: [1.1.1.1]
  - tag: notcn
    upstreams: [1.1.1.1]
  - tag: final
    upstreams: [8.8.8.8]
rules:
  - geosite: cn@ads
    upstream: ads
  - geosite: empty
    upstream: empty
  - geosite: cn
    source_geoip: cn
    upstream: cnclient
  - geosite: cn
    upstream: cn
  - source_geoip: notcn
    domain_suffix: notcn.example
    upstream: notcn
final: final
`, "")

	testCases := []struct {
		meta *Metadata
		name string
		want string
	}{{
		name: "attr",
		meta: newMeta("x.ads.cn-suffix.example", ""),
		want: "ads",
	}, {
		name: "suffix",
		meta: newMeta("www.cn-suffix.example", ""),
		want: "cn",
	}, {
		name: "full",
		meta: newMeta("cn-full.example", ""),
		want: "cn",
	}, {
		name: "full_subdomain",
		meta: newMeta("a.cn-full.example", ""),
		want: "final",
	}, {
		name: "keyword",
		meta: newMeta("a-cnkeyword-b.test", ""),
		want: "cn",
	}, {
		name: "regex",
		meta: newMeta("cn12.example", ""),
		want: "cn",
	}, {
		name: "source_geoip",
		meta: newMeta("cn-full.example", "1.0.1.5"),
		want: "cnclient",
	}, {
		name: "source_geoip_v6",
		meta: newMeta("cn-full.example", "2400:3200::1"),
		want: "cnclient",
	}, {
		name: "reverse_match",
		meta: newMeta("notcn.example", "8.8.4.4"),
		want: "notcn",
	}, {
		name: "reverse_mismatch",
		meta: newMeta("notcn.example", "1.0.1.1"),
		want: "final",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, r.Match(tc.meta).Upstream)
		})
	}
}

func TestIPSet(t *testing.T) {
	t.Parallel()

	s, err := parseIPSet([]string{
		"10.0.0.0/8",
		"10.1.0.0/16",
		"11.0.0.0/8",
		"192.0.2.1",
		"::ffff:198.51.100.0/120",
		"2001:db8::/32",
	})
	require.NoError(t, err)

	// The adjacent and the overlapping ranges are merged.
	assert.Len(t, s.ranges, 4)

	for _, ip := range []string{"10.0.0.0", "11.255.255.255", "192.0.2.1", "198.51.100.7", "2001:db8:ffff::1"} {
		assert.True(t, s.contains(netip.MustParseAddr(ip)), ip)
	}

	for _, ip := range []string{"9.255.255.255", "12.0.0.0", "192.0.2.2", "2001:db9::", "::"} {
		assert.False(t, s.contains(netip.MustParseAddr(ip)), ip)
	}

	assert.False(t, s.contains(netip.Addr{}))
}

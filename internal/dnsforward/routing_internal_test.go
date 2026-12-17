package dnsforward

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghtest"
	"github.com/AdguardTeam/AdGuardHome/internal/dnsroute"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// routingTestUpstream is a localhost upstream that answers A requests with its
// own address and counts the requests.
type routingTestUpstream struct {
	addr     string
	requests atomic.Int32
}

// newRoutingTestUpstream starts an upstream answering with ip.
func newRoutingTestUpstream(t *testing.T, ip string) (u *routingTestUpstream) {
	t.Helper()

	u = &routingTestUpstream{}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		u.requests.Add(1)

		resp := (&dns.Msg{}).SetReply(req)
		if req.Question[0].Qtype == dns.TypeA {
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{
					Name:   req.Question[0].Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				A: net.ParseIP(ip),
			}}
		}

		_ = w.WriteMsg(resp)
	})

	u.addr = aghtest.StartLocalhostUpstream(t, h).String()

	return u
}

// answerIP is a helper that returns the address in the single A record of the
// response.
func answerIP(t *testing.T, resp *dns.Msg) (ip string) {
	t.Helper()

	require.NotNil(t, resp)
	require.Len(t, resp.Answer, 1)

	a, ok := resp.Answer[0].(*dns.A)
	require.True(t, ok)

	return a.A.String()
}

func TestServer_routing(t *testing.T) {
	direct := newRoutingTestUpstream(t, "192.0.2.1")
	proxied := newRoutingTestUpstream(t, "192.0.2.2")
	final := newRoutingTestUpstream(t, "192.0.2.3")

	conf := newCacheRefreshTestConfig()
	conf.CacheRefreshEnabled = false
	conf.UpstreamDNS = []string{"udp://192.0.2.255:53"}
	conf.Routing = &dnsroute.Config{
		Enabled: true,
		UpstreamGroups: []*dnsroute.UpstreamGroupConfig{{
			Tag:       "direct",
			Upstreams: []string{direct.addr},
		}, {
			Tag:       "proxy",
			Upstreams: []string{proxied.addr},
		}, {
			Tag:       "final",
			Upstreams: []string{final.addr},
		}},
		RuleSets: []*dnsroute.RuleSetConfig{{
			Tag:  "cn",
			Type: dnsroute.RuleSetTypeInline,
			Rules: []*dnsroute.HeadlessRuleConfig{{
				RuleItems: dnsroute.RuleItems{
					DomainSuffix: []string{"cn.example"},
				},
			}},
		}},
		Rules: []*dnsroute.RuleConfig{{
			RuleItems: dnsroute.RuleItems{
				QueryType: []dnsroute.QueryType{"ANY"},
			},
			Action: dnsroute.ActionReject,
		}, {
			RuleSet:  []string{"cn"},
			Upstream: "direct",
		}, {
			RuleItems: dnsroute.RuleItems{
				DomainKeyword: []string{"blocked"},
			},
			Upstream: "proxy",
		}},
		Final: "final",
	}

	s := createTestServer(t, &filtering.Config{
		BlockingMode: filtering.BlockingModeDefault,
	}, conf, testTLSConfigProvider)

	startDeferStop(t, s)
	addr := s.dnsProxy.Addr(proxy.ProtoUDP).String()

	resp, err := dns.Exchange(createTestMessage("www.cn.example."), addr)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1", answerIP(t, resp))

	resp, err = dns.Exchange(createTestMessage("a-blocked-site.example."), addr)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.2", answerIP(t, resp))

	resp, err = dns.Exchange(createTestMessage("other.example."), addr)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.3", answerIP(t, resp))

	resp, err = dns.Exchange(createTestMessageWithType("other.example.", dns.TypeANY), addr)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeRefused, resp.Rcode)

	// The responses of the upstream groups are stored in the general cache.
	resp, err = dns.Exchange(createTestMessage("www.cn.example."), addr)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1", answerIP(t, resp))
	assert.Equal(t, int32(1), direct.requests.Load())
	assert.Equal(t, int32(1), proxied.requests.Load())
	assert.Equal(t, int32(1), final.requests.Load())

	// The internal requests use the final upstream group.
	ips, err := s.Resolve(testutil.ContextWithTimeout(t, testTimeout), "ip4", "internal.cn.example")
	require.NoError(t, err)
	require.Len(t, ips, 1)
	assert.Equal(t, "192.0.2.3", ips[0].String())
}

func TestServer_routingCacheRefresh(t *testing.T) {
	const host = "refresh.cn.example"

	var exchanges atomic.Int32
	h := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		exchanges.Add(1)

		resp := aghtest.MatchedResponse(req, dns.TypeA, host, "192.0.2.1")
		resp.Answer[0].Header().Ttl = 1

		_ = w.WriteMsg(resp)
	})
	directAddr := aghtest.StartLocalhostUpstream(t, h).String()
	final := newRoutingTestUpstream(t, "192.0.2.3")

	conf := newCacheRefreshTestConfig()
	conf.Routing = &dnsroute.Config{
		Enabled: true,
		UpstreamGroups: []*dnsroute.UpstreamGroupConfig{{
			Tag:       "direct",
			Upstreams: []string{directAddr},
		}, {
			Tag:       "final",
			Upstreams: []string{final.addr},
		}},
		Rules: []*dnsroute.RuleConfig{{
			RuleItems: dnsroute.RuleItems{
				DomainSuffix: []string{"cn.example"},
			},
			Upstream: "direct",
		}},
		Final: "final",
	}

	s := createTestServer(t, &filtering.Config{
		BlockingMode: filtering.BlockingModeDefault,
	}, conf, testTLSConfigProvider)

	startDeferStop(t, s)
	addr := s.dnsProxy.Addr(proxy.ProtoUDP).String()

	resp, err := dns.Exchange(createTestMessage(host+"."), addr)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1", answerIP(t, resp))

	// The entry is refreshed through the routed upstream group, not the
	// final one.
	require.Eventually(t, func() (ok bool) {
		c, _ := s.CacheRefreshCounters()

		return exchanges.Load() >= 2 && c.Refreshed > 0
	}, 5*time.Second, 50*time.Millisecond)

	assert.Zero(t, final.requests.Load())
}

func TestServer_routingInvalid(t *testing.T) {
	conf := newCacheRefreshTestConfig()
	conf.Routing = &dnsroute.Config{
		Enabled: true,
		UpstreamGroups: []*dnsroute.UpstreamGroupConfig{{
			Tag:       "a",
			Upstreams: []string{"[/only.example/]1.1.1.1"},
		}},
		Final: "a",
	}

	s := createTestServer(t, &filtering.Config{
		BlockingMode: filtering.BlockingModeDefault,
	}, newCacheRefreshTestConfig(), testTLSConfigProvider)

	err := s.Prepare(testutil.ContextWithTimeout(t, testTimeout), &conf)
	assert.ErrorContains(t, err, `upstream group "a": no default upstreams`)
}

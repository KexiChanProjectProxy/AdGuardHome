package dnsforward

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/dnsroute"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/stringutil"
)

// routing is the prepared DNS routing: the router and the upstream
// configurations of its groups.
type routing struct {
	// router selects the upstream groups.  It must not be nil.
	router *dnsroute.Router

	// groups are the configurations of the upstream groups, other than the
	// final one, by tag.  They use the general cache of the proxy.
	groups map[string]*proxy.CustomUpstreamConfig

	// configs is the set of the values of groups.
	configs map[*proxy.CustomUpstreamConfig]struct{}

	// final is the configuration of the final upstream group, which is used
	// as the general upstream configuration of the proxy.
	final *proxy.UpstreamConfig
}

// routingEnabled returns true if the DNS routing is enabled in conf.
func (conf *ServerConfig) routingEnabled() (ok bool) {
	return conf.Routing != nil && conf.Routing.Enabled
}

// prepareRouting prepares the DNS routing from s.conf, replacing the previous
// one.  opts are used to create the upstreams.  s.serverLock is expected to be
// locked or the Server not running.
func (s *Server) prepareRouting(ctx context.Context, opts *upstream.Options) (err error) {
	s.closeRouting(ctx)

	l := s.baseLogger.With(slogutil.KeyPrefix, "dnsroute")
	c := s.conf.Routing
	err = c.Validate()
	if err != nil {
		return fmt.Errorf("dns routing: %w", err)
	}

	l.InfoContext(ctx, "dns routing is enabled; upstream_dns and upstream_dns_file are ignored")

	rt := &routing{
		groups:  map[string]*proxy.CustomUpstreamConfig{},
		configs: map[*proxy.CustomUpstreamConfig]struct{}{},
	}
	defer func() {
		if err != nil {
			rt.close(ctx, l)
		}
	}()

	for _, g := range c.UpstreamGroups {
		var uc *proxy.UpstreamConfig
		uc, err = newGroupUpstreamConfig(g, opts)
		if err != nil {
			return fmt.Errorf("dns routing: upstream group %q: %w", g.Tag, err)
		}

		if g.Tag == c.Final {
			rt.final = uc

			continue
		}

		cuc := proxy.NewSharedCacheCustomUpstreamConfig(uc)
		rt.groups[g.Tag] = cuc
		rt.configs[cuc] = struct{}{}
	}

	rt.router, err = dnsroute.NewRouter(ctx, &dnsroute.RouterConfig{
		Logger:     l,
		Config:     c,
		HTTPClient: s.conf.RoutingHTTPClient,
		CacheDir:   s.conf.RoutingCacheDir,
	})
	if err != nil {
		return fmt.Errorf("dns routing: %w", err)
	}

	s.conf.UpstreamConfig = rt.final
	s.routing.Store(rt)

	return nil
}

// newGroupUpstreamConfig returns the upstream configuration of the group.
func newGroupUpstreamConfig(
	g *dnsroute.UpstreamGroupConfig,
	opts *upstream.Options,
) (uc *proxy.UpstreamConfig, err error) {
	upstreams := g.Upstreams
	if g.File != "" {
		// #nosec G304 -- Trust the path explicitly given by the user.
		data, readErr := os.ReadFile(g.File)
		if readErr != nil {
			return nil, fmt.Errorf("reading upstreams file: %w", readErr)
		}

		upstreams = append(upstreams[:len(upstreams):len(upstreams)], stringutil.SplitTrimmed(string(data), "\n")...)
	}

	upstreams = stringutil.FilterOut(upstreams, aghnet.IsCommentOrEmpty)
	uc, err = proxy.ParseUpstreamsConfig(upstreams, opts)
	if err != nil {
		return nil, fmt.Errorf("parsing upstreams: %w", err)
	} else if len(uc.Upstreams) == 0 {
		return nil, errors.WithDeferred(errors.Error("no default upstreams"), uc.Close())
	}

	return uc, nil
}

// startRouting starts the background updates of the DNS routing, if it's
// enabled.
func (s *Server) startRouting(ctx context.Context) {
	if rt := s.routing.Load(); rt != nil {
		rt.router.Start(ctx)
	}
}

// stopRouting stops the background updates of the DNS routing, if it's
// enabled.
func (s *Server) stopRouting() {
	if rt := s.routing.Load(); rt != nil {
		rt.router.Stop()
	}
}

// closeRouting stops and closes the current DNS routing, if any.
func (s *Server) closeRouting(ctx context.Context) {
	rt := s.routing.Swap(nil)
	if rt == nil {
		return
	}

	rt.close(ctx, s.logger)
}

// close releases the resources of rt.  The final upstream configuration is
// closed by the proxy using it.
func (rt *routing) close(ctx context.Context, l *slog.Logger) {
	if rt.router != nil {
		err := rt.router.Close()
		if err != nil {
			l.ErrorContext(ctx, "closing dns router", slogutil.KeyError, err)
		}
	}

	for tag, cuc := range rt.groups {
		err := cuc.Close()
		if err != nil {
			l.ErrorContext(ctx, "closing upstream group", "tag", tag, slogutil.KeyError, err)
		}
	}
}

// routeResult is the result of routing a request.
type routeResult struct {
	// conf is the upstream configuration for the request.  It's nil for the
	// final upstream group.
	conf *proxy.CustomUpstreamConfig

	// tag is the tag of the selected upstream group.
	tag string

	// rule is the index of the matched rule, or -1.
	rule int

	// reject is true if the request must be refused.
	reject bool

	// ok is false if the routing is disabled.
	ok bool
}

// route selects the upstream group for the request from pctx using the DNS
// routing, if it's enabled.  pctx must not be nil and must have a request
// with a question.
func (s *Server) route(pctx *proxy.DNSContext) (res routeResult) {
	rt := s.routing.Load()
	if rt == nil {
		return routeResult{}
	}

	q := pctx.Req.Question[0]
	m := dnsroute.NewMetadata(q.Name, q.Qtype, pctx.Addr.Addr(), protoNetwork(pctx.Proto))
	r := rt.router.Match(m)

	return routeResult{
		conf:   rt.groups[r.Upstream],
		tag:    r.Upstream,
		rule:   r.RuleIndex,
		reject: r.Reject,
		ok:     true,
	}
}

// protoNetwork returns the transport network of proto for the network rule
// items.
func protoNetwork(proto proxy.Proto) (network string) {
	switch proto {
	case proxy.ProtoUDP, proxy.ProtoQUIC:
		return "udp"
	case proxy.ProtoTCP, proxy.ProtoTLS, proxy.ProtoHTTPS:
		return "tcp"
	default:
		return ""
	}
}

// isRoutingConfig returns true if conf is an upstream configuration of the
// current DNS routing.
func (s *Server) isRoutingConfig(conf *proxy.CustomUpstreamConfig) (ok bool) {
	rt := s.routing.Load()
	if rt == nil {
		return false
	}

	_, ok = rt.configs[conf]

	return ok
}

// setRoutedUpstream applies the DNS routing to the request in pctx if the
// client has no custom upstreams.  It returns false if the request must be
// refused.  l and pctx must not be nil.
func (s *Server) setRoutedUpstream(
	ctx context.Context,
	l *slog.Logger,
	pctx *proxy.DNSContext,
) (ok bool) {
	if pctx.CustomUpstreamConfig != nil || len(pctx.Req.Question) == 0 {
		return true
	}

	res := s.route(pctx)
	if !res.ok {
		return true
	}

	if res.reject {
		l.DebugContext(ctx, "dns routing: rejected", "rule", res.rule)

		return false
	}

	l.DebugContext(ctx, "dns routing: selected upstream group", "group", res.tag, "rule", res.rule)
	pctx.CustomUpstreamConfig = res.conf

	return true
}

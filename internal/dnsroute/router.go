package dnsroute

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

// RouterConfig is the configuration of a [Router].
type RouterConfig struct {
	// Logger is used for logging.  It must not be nil.
	Logger *slog.Logger

	// Config is the routing configuration.  It must not be nil, must be
	// enabled, and must be valid.
	Config *Config

	// HTTPClient is used to download the remote rule sets.  It must not be
	// nil if there are remote rule sets.
	HTTPClient *http.Client

	// CacheDir is the directory for the downloaded remote rule sets.  It must
	// not be empty if there are remote rule sets.
	CacheDir string
}

// Router selects the action for DNS requests using the routing rules.  It's
// safe for concurrent use.
type Router struct {
	logger     *slog.Logger
	httpClient *http.Client
	geoIP      geoIPDB
	cancel     context.CancelFunc
	final      string
	rules      []*routeRule
	ruleSets   []*RuleSet
	wg         sync.WaitGroup

	// mu protects cancel.
	mu sync.Mutex
}

// routeRule is a compiled top-level rule.
type routeRule struct {
	matcher  matcher
	action   string
	upstream string
}

// Result is the result of matching a request.
type Result struct {
	// Upstream is the tag of the upstream group for the request.  It's empty
	// if Reject is true.
	Upstream string

	// RuleIndex is the index of the matched rule, or -1 if no rule matched
	// and the final upstream group is used.
	RuleIndex int

	// Reject is true if the request should be refused.
	Reject bool
}

// NewRouter loads the rule sets and the geo databases and compiles the rules.
// c must not be nil.
func NewRouter(ctx context.Context, c *RouterConfig) (r *Router, err error) {
	conf := c.Config
	err = conf.Validate()
	if err != nil {
		return nil, err
	}

	r = &Router{
		logger:     c.Logger,
		httpClient: c.HTTPClient,
		final:      conf.Final,
	}

	env := &compileEnv{ruleSets: make(map[string]*RuleSet, len(conf.RuleSets))}
	for _, rsc := range conf.RuleSets {
		var rs *RuleSet
		rs, err = newRuleSet(ctx, c.Logger, rsc, c.CacheDir)
		if err != nil {
			return nil, fmt.Errorf("rule set %q: %w", rsc.Tag, err)
		}

		env.ruleSets[rsc.Tag] = rs
		r.ruleSets = append(r.ruleSets, rs)
	}

	err = r.openGeoData(conf, env)
	if err != nil {
		return nil, err
	}

	for i, rc := range conf.Rules {
		var m matcher
		m, err = env.compile(rc, 0)
		if err != nil {
			return nil, errors.WithDeferred(fmt.Errorf("rules: at index %d: %w", i, err), r.Close())
		}

		r.rules = append(r.rules, &routeRule{
			matcher:  m,
			action:   cmp.Or(rc.Action, ActionRoute),
			upstream: rc.Upstream,
		})
	}

	return r, nil
}

// openGeoData opens the geo databases from conf and adds them to env.
func (r *Router) openGeoData(conf *Config, env *compileEnv) (err error) {
	if conf.GeoSite != "" {
		env.geoSite, err = openGeoSite(conf.GeoSite)
		if err != nil {
			return fmt.Errorf("geosite: %w", err)
		}
	}

	if conf.GeoIP != "" {
		r.geoIP, err = openGeoIP(conf.GeoIP)
		if err != nil {
			return fmt.Errorf("geoip: %w", err)
		}

		env.geoIP = r.geoIP
	}

	return nil
}

// Match returns the action for the request described by m.  m must not be nil.
func (r *Router) Match(m *Metadata) (res Result) {
	for i, rule := range r.rules {
		if !rule.matcher.match(m, matchState{}) {
			continue
		}

		return Result{
			Upstream:  rule.upstream,
			RuleIndex: i,
			Reject:    rule.action == ActionReject,
		}
	}

	return Result{Upstream: r.final, RuleIndex: -1}
}

// Final returns the tag of the final upstream group.
func (r *Router) Final() (tag string) {
	return r.final
}

// Start starts the updates of the remote rule sets in the background, if they
// aren't running yet.  ctx is only used for logging.
func (r *Router) Start(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.cancel != nil {
		return
	}

	ctx, r.cancel = context.WithCancel(context.WithoutCancel(ctx))
	for _, rs := range r.ruleSets {
		if rs.conf.Type != RuleSetTypeRemote {
			continue
		}

		r.wg.Go(func() {
			r.updateLoop(ctx, rs)
		})
	}
}

// updateRetryInterval is the interval between the retries of a failed remote
// rule set update.
const updateRetryInterval = 5 * time.Minute

// updateTimeout is the timeout of a remote rule set download.
const updateTimeout = 2 * time.Minute

// updateLoop updates the remote rule set until ctx is canceled.
func (r *Router) updateLoop(ctx context.Context, rs *RuleSet) {
	defer slogutil.RecoverAndLog(ctx, r.logger)

	l := r.logger.With("tag", rs.conf.Tag)
	wait := rs.nextUpdate()
	for {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()

			return
		case <-timer.C:
		}

		updCtx, cancel := context.WithTimeout(ctx, updateTimeout)
		err := rs.update(updCtx, r.httpClient)
		cancel()

		if err != nil {
			if ctx.Err() != nil {
				return
			}

			l.WarnContext(ctx, "updating remote rule set", slogutil.KeyError, err)
			wait = updateRetryInterval
			if rs.matchers() != nil {
				wait = min(rs.updateInterval(), updateRetryInterval*6)
			}

			continue
		}

		l.InfoContext(ctx, "updated remote rule set", "rules", len(rs.matchers()))
		wait = rs.updateInterval()
	}
}

// Stop stops the updates of the remote rule sets, if they're running.
func (r *Router) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.cancel == nil {
		return
	}

	r.cancel()
	r.wg.Wait()
	r.cancel = nil
}

// Close stops the updates and releases the resources of r.
func (r *Router) Close() (err error) {
	r.Stop()

	if r.geoIP != nil {
		return r.geoIP.close()
	}

	return nil
}

// compileEnv is the environment for compiling the top-level rules.
type compileEnv struct {
	ruleSets map[string]*RuleSet
	geoSite  *geoSiteDB
	geoIP    geoIPDB
}

// compile compiles a top-level rule or a subrule of a logical one.
func (e *compileEnv) compile(c *RuleConfig, depth int) (m matcher, err error) {
	if depth > maxLogicalDepth {
		return nil, errors.Error("logical rule nested too deep")
	}

	if c.Type == RuleTypeLogical {
		lr := &logicalRule{and: c.Mode == LogicalModeAnd, invert: c.Invert}
		for i, sub := range c.Rules {
			var sm matcher
			sm, err = e.compile(sub, depth+1)
			if err != nil {
				return nil, fmt.Errorf("rules: at index %d: %w", i, err)
			}

			lr.rules = append(lr.rules, sm)
		}

		return lr, nil
	}

	r, err := compileDefaultItems(&c.RuleItems, c.Invert)
	if err != nil {
		return nil, err
	}

	r.ipCIDRMatchSource = c.RuleSetIPCIDRMatchSource
	for _, tag := range c.RuleSet {
		r.ruleSets = append(r.ruleSets, e.ruleSets[tag])
	}

	err = e.addGeoSite(r, c.GeoSite)
	if err != nil {
		return nil, err
	}

	err = e.addSourceGeoIP(r, c.SourceGeoIP)
	if err != nil {
		return nil, err
	}

	return r, nil
}

// addGeoSite adds the items for the GeoSite codes to r.
func (e *compileEnv) addGeoSite(r *defaultRule, codes []string) (err error) {
	if len(codes) == 0 {
		return nil
	} else if e.geoSite == nil {
		return errors.Error("geosite: no geosite file configured")
	}

	for _, code := range codes {
		var items []item
		items, err = e.geoSite.items(code)
		if err != nil {
			return err
		}

		r.destination = append(r.destination, items...)
	}

	return nil
}

// addSourceGeoIP adds the items for the GeoIP country codes to r.
func (e *compileEnv) addSourceGeoIP(r *defaultRule, codes []string) (err error) {
	if len(codes) == 0 {
		return nil
	} else if e.geoIP == nil {
		return errors.Error("source_geoip: no geoip file configured")
	}

	for _, code := range codes {
		var it item
		it, err = e.geoIP.items(code)
		if err != nil {
			return fmt.Errorf("source_geoip: %w", err)
		}

		r.source = append(r.source, it)
	}

	return nil
}

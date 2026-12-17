package dnsroute

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghrenameio"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

// maxRuleSetSize is the maximum size of a rule set file.
const maxRuleSetSize = 64 << 20

// RuleSet is a loaded rule set.  It's safe for concurrent use.
type RuleSet struct {
	// rules are the compiled rules.  It's nil until a remote rule set is
	// downloaded.
	rules atomic.Pointer[[]matcher]

	// conf is the configuration of the rule set.
	conf *RuleSetConfig

	// format is the format of a local or remote rule set.
	format string

	// cachePath is the path to the downloaded copy of a remote rule set.
	cachePath string
}

// matchers returns the current rules of rs.
func (rs *RuleSet) matchers() (rules []matcher) {
	p := rs.rules.Load()
	if p == nil {
		return nil
	}

	return *p
}

// set replaces the rules of rs.
func (rs *RuleSet) set(rules []matcher) {
	rs.rules.Store(&rules)
}

// newRuleSet loads the rule set.  A remote rule set is loaded from its cached
// copy in cacheDir, if any.  l must not be nil.
func newRuleSet(
	ctx context.Context,
	l *slog.Logger,
	c *RuleSetConfig,
	cacheDir string,
) (rs *RuleSet, err error) {
	rs = &RuleSet{conf: c}
	if c.Type == RuleSetTypeInline {
		rules := make([]matcher, 0, len(c.Rules))
		for i, rc := range c.Rules {
			var m matcher
			m, err = compileHeadless(rc, 0)
			if err != nil {
				return nil, fmt.Errorf("rule at index %d: %w", i, err)
			}

			rules = append(rules, m)
		}

		rs.set(rules)

		return rs, nil
	}

	rs.format, err = c.format()
	if err != nil {
		return nil, err
	}

	if c.Type == RuleSetTypeLocal {
		var rules []matcher
		rules, err = readRuleSetFile(c.Path, rs.format)
		if err != nil {
			return nil, err
		}

		rs.set(rules)

		return rs, nil
	}

	if cacheDir == "" {
		return nil, errors.Error("no directory for remote rule sets")
	}

	rs.cachePath = filepath.Join(cacheDir, cacheFileName(c))
	rules, err := readRuleSetFile(rs.cachePath, rs.format)
	switch {
	case err == nil:
		rs.set(rules)
	case errors.Is(err, os.ErrNotExist):
		l.InfoContext(ctx, "remote rule set not downloaded yet", "tag", c.Tag)
	default:
		l.WarnContext(ctx, "reading cached remote rule set", "tag", c.Tag, slogutil.KeyError, err)
	}

	return rs, nil
}

// cacheFileName returns the name of the cached copy of a remote rule set.
func cacheFileName(c *RuleSetConfig) (name string) {
	ext := ".srs"
	if f, _ := c.format(); f == RuleSetFormatSource {
		ext = ".json"
	}

	return url.PathEscape(c.Tag) + ext
}

// readRuleSetFile reads the rule set file in the format.
func readRuleSetFile(filePath, format string) (rules []matcher, err error) {
	// #nosec G304 -- Trust the path explicitly given by the user.
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.WithDeferred(err, f.Close()) }()

	return readRuleSet(io.LimitReader(f, maxRuleSetSize), format)
}

// readRuleSet reads the rule set in the format.
func readRuleSet(r io.Reader, format string) (rules []matcher, err error) {
	if format == RuleSetFormatSource {
		return readSource(r)
	}

	return readSRS(r)
}

// updateInterval returns the interval between the updates of a remote rule set.
func (rs *RuleSet) updateInterval() (ivl time.Duration) {
	if ivl = time.Duration(rs.conf.UpdateInterval); ivl > 0 {
		return ivl
	}

	return DefaultUpdateInterval
}

// nextUpdate returns the time until the next update of a remote rule set,
// based on the modification time of its cached copy.
func (rs *RuleSet) nextUpdate() (d time.Duration) {
	fi, err := os.Stat(rs.cachePath)
	if err != nil {
		return 0
	}

	return max(time.Until(fi.ModTime().Add(rs.updateInterval())), 0)
}

// update downloads the remote rule set, replaces its rules, and saves the
// cached copy.
func (rs *RuleSet) update(ctx context.Context, cli *http.Client) (err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rs.conf.URL, nil)
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}

	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("requesting: %w", err)
	}
	defer func() { err = errors.WithDeferred(err, resp.Body.Close()) }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleSetSize+1))
	if err != nil {
		return fmt.Errorf("reading body: %w", err)
	} else if len(data) > maxRuleSetSize {
		return fmt.Errorf("rule set larger than %d bytes", maxRuleSetSize)
	}

	rules, err := readRuleSet(bytes.NewReader(data), rs.format)
	if err != nil {
		return fmt.Errorf("parsing: %w", err)
	}

	err = writeFileAtomic(rs.cachePath, data)
	if err != nil {
		return fmt.Errorf("saving: %w", err)
	}

	rs.set(rules)

	return nil
}

// writeFileAtomic writes data to the file at filePath, creating its directory
// if needed.
func writeFileAtomic(filePath string, data []byte) (err error) {
	err = os.MkdirAll(filepath.Dir(filePath), 0o700)
	if err != nil {
		return err
	}

	f, err := aghrenameio.NewPendingFile(filePath, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = aghrenameio.WithDeferredCleanup(err, f) }()

	_, err = f.Write(data)

	return err
}

// urlBase returns the last element of the URL path.
func urlBase(rawURL string) (base string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}

	return path.Base(u.Path)
}

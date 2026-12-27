// Package sequence enforces request order per client (issue #404): a
// sensitive request is refused unless the same client made an earlier one
// within a window, e.g. "POST /checkout/confirm requires GET /cart within 10m".
package sequence

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	maxRules = 50
	// MaxPerService caps the remembered (client, step) pairs per service.
	MaxPerService = 100000
	maxWithin     = 24 * time.Hour
)

// Step is a method and path: an exact path, or a prefix when written with a
// trailing "*". Method "*" is any.
type Step struct {
	Method, Path string
	Prefix       bool
}

func (s Step) String() string {
	p := s.Path
	if s.Prefix {
		p += "*"
	}
	return s.Method + " " + p
}

// Match reports whether method and path (service prefix stripped) are this step.
func (s Step) Match(method, path string) bool {
	if s.Method != "*" && s.Method != method {
		return false
	}
	if s.Prefix {
		return strings.HasPrefix(path, s.Path)
	}
	return path == s.Path
}

// Rule is one "METHOD /path requires METHOD /path within DURATION" line.
type Rule struct {
	Target, Requires Step
	Within           time.Duration
}

func (r Rule) String() string {
	return r.Target.String() + " requires " + r.Requires.String() + " within " + r.Within.String()
}

// Parse reads one rule per line; blank lines and "#" comments are skipped.
func Parse(text string) ([]Rule, error) {
	var out []Rule
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 7 || !strings.EqualFold(f[2], "requires") || !strings.EqualFold(f[5], "within") {
			return nil, fmt.Errorf("line %d: want \"METHOD /path requires METHOD /path within 10m\"", i+1)
		}
		t, err := parseStep(f[0], f[1])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		req, err := parseStep(f[3], f[4])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		d, err := time.ParseDuration(f[6])
		if err != nil || d < time.Second || d > maxWithin {
			return nil, fmt.Errorf("line %d: within %q: want a duration from 1s to 24h, e.g. 10m", i+1, f[6])
		}
		out = append(out, Rule{Target: t, Requires: req, Within: d})
	}
	if len(out) > maxRules {
		return nil, fmt.Errorf("at most %d sequence rules", maxRules)
	}
	return out, nil
}

func parseStep(method, path string) (Step, error) {
	m := strings.ToUpper(method)
	if m == "" || (m != "*" && strings.Trim(m, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "") {
		return Step{}, fmt.Errorf("method %q: want a word like POST, or *", method)
	}
	p, prefix := strings.CutSuffix(path, "*")
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "*") || len(p) > 256 {
		return Step{}, fmt.Errorf("path %q: must start with / and may only end in *", path)
	}
	return Step{Method: m, Path: p, Prefix: prefix}, nil
}

type table struct {
	seen  map[[16]byte]time.Time // hash of client + step -> last time
	reset time.Time              // emptied when full; fail open for a window after
}

// Tracker remembers, in memory, when each client last completed each step a
// rule requires. A restart or a full table forgets, so for one window after
// either, a missing step is allowed (fails open).
type Tracker struct {
	mu    sync.Mutex
	start time.Time
	svc   map[int]*table
}

// New returns an empty tracker; now is its start.
func New(now time.Time) *Tracker {
	return &Tracker{start: now, svc: map[int]*table{}}
}

func key(client string, s Step) [16]byte {
	h := sha256.Sum256([]byte(client + "\x00" + s.String()))
	return [16]byte(h[:16])
}

// Check returns the first rule the request breaks, nil when it breaks none.
func (t *Tracker) Check(svc int, rules []Rule, client, method, path string, now time.Time) *Rule {
	t.mu.Lock()
	defer t.mu.Unlock()
	tb := t.svc[svc]
	since := t.start
	if tb != nil && tb.reset.After(since) {
		since = tb.reset
	}
	for i := range rules {
		r := &rules[i]
		if !r.Target.Match(method, path) || now.Sub(since) < r.Within {
			continue
		}
		if tb != nil {
			if at, ok := tb.seen[key(client, r.Requires)]; ok && now.Sub(at) <= r.Within {
				continue
			}
		}
		return r
	}
	return nil
}

// Done records a successful request as every required step it matches.
func (t *Tracker) Done(svc int, rules []Rule, client, method, path string, now time.Time) {
	var keep time.Duration
	var keys [][16]byte
	for _, r := range rules {
		keep = max(keep, r.Within)
		if r.Requires.Match(method, path) {
			keys = append(keys, key(client, r.Requires))
		}
	}
	if len(keys) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	tb := t.svc[svc]
	if tb == nil {
		tb = &table{seen: map[[16]byte]time.Time{}}
		t.svc[svc] = tb
	}
	if len(tb.seen)+len(keys) > MaxPerService {
		for k, at := range tb.seen {
			if now.Sub(at) > keep {
				delete(tb.seen, k)
			}
		}
		// Pruning that frees little would rescan on every request.
		if len(tb.seen) > MaxPerService*9/10 {
			clear(tb.seen)
			tb.reset = now
		}
	}
	for _, k := range keys {
		tb.seen[k] = now
	}
}

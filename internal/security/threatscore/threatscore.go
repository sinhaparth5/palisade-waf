// Package threatscore computes a unified per-IP threat-intelligence score
// (issue #12) by combining signals that today are siloed: autoban's
// existing point history, the bot-analysis score, ASN/hosting
// classification, geo risk, and JA4 fingerprint repeat-offender history.
//
// It is a read model, not an enforcement mechanism — nothing in this
// package blocks or challenges a request. It only computes and persists a
// score (and the per-signal breakdown behind it) so the admin UI can show
// how risky an IP looks. Automated enforcement driven by this score is
// tracked separately (issue #16).
//
// Like autoban.Banner and webhook.Pusher, Scorer.Record is registered as a
// log-worker fan-out hook via storage.DB.SetThreatScoreFn — it runs on the
// single log-worker goroutine, so it must stay fast: an in-memory read of
// autoban's history, a local IP2Proxy lookup when one is configured, plus a
// couple of indexed SQLite writes. No network I/O.
//
// Record also caches the score it just computed in memory, read back
// synchronously via CurrentScore — used by threat-score-driven adaptive
// enforcement (issue #16) to make a per-request decision without a SQLite
// read on the hot path (mirroring blocklist/geo's in-memory-cache model,
// not adding a new query-per-request pattern). Because Record runs
// asynchronously after the request that produced it has already been
// logged, CurrentScore for a given IP always reflects that IP's *previous*
// requests, never the one currently in flight — the same one-request lag
// autoban's ban already has.
//
// Scoring per event (each component capped, total capped at 100):
//
//	autoban's current point total for the IP   up to 40
//	bot.Analyze score already on the log entry up to 20
//	ASN/org looks like hosting/VPN, or an IP2Proxy hit (issue #324) flat 15
//	country has an admin-configured geo block rule flat 10
//	JA4 fingerprint's lifetime blocked-hit count up to 15
//	(or its JA4 + HTTP/2 pair's, or 10 when the User-Agent names a
//	browser whose HTTP/2 stack doesn't send that preface; issue #401)
package threatscore

import (
	"log"
	"sync"
	"time"

	"palisade/internal/security/h2fp"
	"palisade/internal/security/ratelimit"
	"palisade/internal/storage"

	"github.com/ip2location/ip2proxy-go/v4"
)

const (
	maxAutobanScore = 40
	maxBotScore     = 20
	asnScore        = 15
	geoRiskScore    = 10
	maxJA4Score     = 15
	ja4ScorePerHit  = 3
	h2MismatchScore = 10
)

// janitorInterval/idleTTL bound the in-memory score cache — a public-facing
// proxy sees an unbounded number of distinct client IPs over time, same
// reasoning as ratelimit.Limiter's bucket map. idleTTL is much longer than
// ratelimit's (5m): a threat score is meant to reflect standing reputation,
// not a short-lived rate-limit window, and letting it decay too fast would
// mean a brief lull in traffic silently resets a high-risk IP back to 0.
const (
	janitorInterval = time.Minute
	idleTTL         = 30 * time.Minute
)

// store is the subset of *storage.DB the scorer needs — an interface so
// tests can run against a fake without a real database.
type store interface {
	UpsertIPThreatScore(storage.IPThreatScore) error
	BumpJA4Reputation(ja4 string, blocked bool) (hits, blockedHits int, err error)
}

// Scorer accumulates the composite per-IP threat score.
type Scorer struct {
	db           store
	autobanScore func(ip string) int

	mu            sync.RWMutex
	riskCountries map[string]bool
	scores        map[string]int       // in-memory cache backing CurrentScore
	lastSeen      map[string]time.Time // bounds the scores map, mirrors ratelimit.Limiter's bucket janitor

	stop chan struct{}
	once sync.Once

	// proxy is the optional IP2Proxy BIN. Nil means the ASN heuristic is
	// the only hosting signal. proxyPX1 is that file's package: PX1 has no
	// proxy-type column (see proxyKind).
	proxy     *ip2proxy.DB
	proxyPX1  bool
	proxyFail sync.Once
	proxyMu   sync.Mutex
	proxySeen map[string]string // ProxyType's answers, at most proxyCacheMax

	now func() time.Time // injectable for tests
}

// New builds a Scorer and starts its janitor goroutine. autobanScore is
// typically (*autoban.Banner).Score — injected rather than imported
// directly so this package doesn't need to know how autoban stores its
// history, only that it can report a current point total for an IP.
// proxy is an IP2Proxy BIN from OpenProxyDB; nil leaves the ASN/keyword
// heuristic as the only hosting signal.
func New(db *storage.DB, autobanScore func(ip string) int, proxy *ip2proxy.DB) *Scorer {
	s := &Scorer{
		db:            db,
		autobanScore:  autobanScore,
		riskCountries: make(map[string]bool),
		scores:        make(map[string]int),
		lastSeen:      make(map[string]time.Time),
		stop:          make(chan struct{}),
		now:           time.Now,
	}
	s.setProxy(proxy)
	go s.janitor()
	return s
}

// Stop terminates the janitor goroutine. Safe to call more than once.
func (s *Scorer) Stop() { s.once.Do(func() { close(s.stop) }) }

// CurrentScore returns ip's most recently computed composite score, or 0 if
// Record has never processed a request from ip (or its cache entry has
// idled out). Safe to call from the request hot path — pure in-memory read,
// no SQLite. See the package doc comment for the one-request lag this
// implies.
func (s *Scorer) CurrentScore(ip string) int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.scores[ratelimit.ClientKey(ip)]
}

func (s *Scorer) janitor() {
	ticker := time.NewTicker(janitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.evictIdle()
		case <-s.stop:
			return
		}
	}
}

// evictIdle drops cached scores for IPs not seen within idleTTL.
func (s *Scorer) evictIdle() {
	cutoff := s.now().Add(-idleTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	for ip, t := range s.lastSeen {
		if t.Before(cutoff) {
			delete(s.lastSeen, ip)
			delete(s.scores, ip)
		}
	}
}

// ReloadGeoRules recomputes the set of countries treated as a geo-risk
// signal, from any admin-configured "block" geo rule (global or per-app).
// Reusing the existing geo_rules table means there's no new admin-facing
// config surface for this — if an admin has already flagged a country as
// block-worthy, that's exactly the "geo risk" signal this component wants.
// Call after every geo-rule change, the same way geo.Blocker.Reload is
// already called, so the risk set stays current without a restart.
func (s *Scorer) ReloadGeoRules(rules []storage.GeoRule) {
	m := make(map[string]bool, len(rules))
	for _, r := range rules {
		if r.RuleType == "block" {
			m[r.CountryCode] = true
		}
	}
	s.mu.Lock()
	s.riskCountries = m
	s.mu.Unlock()
}

// Record computes and persists e's client IP's composite threat score. It
// runs on the storage log-worker goroutine (see the package doc comment).
func (s *Scorer) Record(e storage.RequestLog) {
	if e.RealIP == "" {
		return
	}

	autobanPart := clamp(s.autobanScore(e.RealIP), 0, maxAutobanScore)
	botPart := clamp(e.BotScore, 0, maxBotScore)

	// Flat 15, not a sum: a cloud ASN the heuristic already knows and a
	// BIN row for the same address are one signal. The heuristic is first
	// so a hit there skips the file read.
	asnPart := 0
	if classify(e.ASN, e.Org) || s.proxyHit(e.RealIP) {
		asnPart = asnScore
	}

	geoPart := 0
	s.mu.RLock()
	risky := s.riskCountries[e.Country]
	s.mu.RUnlock()
	if e.Country != "" && risky {
		geoPart = geoRiskScore
	}

	ja4Part := 0
	if e.JA4 != "" {
		if _, blockedHits, err := s.db.BumpJA4Reputation(e.JA4, e.Blocked); err == nil {
			ja4Part = clamp(blockedHits*ja4ScorePerHit, 0, maxJA4Score)
		}
		if e.H2 != "" {
			if _, blockedHits, err := s.db.BumpJA4Reputation(h2fp.PairKey(e.JA4, e.H2), e.Blocked); err == nil {
				ja4Part = max(ja4Part, clamp(blockedHits*ja4ScorePerHit, 0, maxJA4Score))
			}
		}
	}
	if h2fp.Mismatch(e.UserAgent, e.H2) {
		ja4Part = max(ja4Part, h2MismatchScore)
	}

	total := clamp(autobanPart+botPart+asnPart+geoPart+ja4Part, 0, 100)

	// Update the in-memory cache regardless of whether the DB write below
	// succeeds — CurrentScore should reflect the freshest computed value for
	// live enforcement decisions even if SQLite hiccups.
	s.mu.Lock()
	key := ratelimit.ClientKey(e.RealIP) // one score per IPv6 /64 (issue #131)
	s.scores[key] = total
	s.lastSeen[key] = s.now()
	s.mu.Unlock()

	err := s.db.UpsertIPThreatScore(storage.IPThreatScore{
		IP:           e.RealIP,
		Total:        total,
		AutobanScore: autobanPart,
		BotScore:     botPart,
		ASNScore:     asnPart,
		GeoScore:     geoPart,
		JA4Score:     ja4Part,
		UpdatedAt:    s.now(),
	})
	if err != nil {
		log.Printf("threatscore: store score for %s: %v", e.RealIP, err)
	}
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

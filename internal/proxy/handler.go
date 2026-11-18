package proxy

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"palisade/internal/ext"
	"palisade/internal/notify/metrics"
	"palisade/internal/security/adaptive"
	"palisade/internal/security/asn"
	"palisade/internal/security/blocklist"
	"palisade/internal/security/bot"
	"palisade/internal/security/breach"
	"palisade/internal/security/challenge"
	"palisade/internal/security/clamav"
	"palisade/internal/security/geo"
	"palisade/internal/security/h2fp"
	ja4pkg "palisade/internal/security/ja4"
	"palisade/internal/security/jwtauth"
	"palisade/internal/security/ratelimit"
	"palisade/internal/security/sequence"
	"palisade/internal/security/stuffing"
	"palisade/internal/security/threatscore"
	"palisade/internal/security/waf"
	"palisade/internal/security/wsinspect"
	"palisade/internal/services"
	"palisade/internal/storage"

	"github.com/labstack/echo/v5"
)

const serverHeader = "Palisade"

// unmatchedHostAppName is logged/labeled in place of a real service name
// when registry.Match finds no service for the request's Host — e.g. a
// client hitting this server's bare IP/listen address directly rather than
// a configured service domain. Before this, appName stayed "" and Match
// silently fell back to the first configured service, so direct-IP traffic
// was proxied to (and logged under) an arbitrary service that had nothing
// to do with the request.
const unmatchedHostAppName = "VPS"

type Handler struct {
	wafMu        sync.RWMutex
	wafDefault   *waf.Engine
	wafByService map[string]*waf.Engine // service name -> engine with extra per-service SecRuleRemoveById; only populated for services with an exception
	challengerMu sync.RWMutex
	challenger   *challenge.Challenger // nil = bot protection disabled
	ratelimitMu  sync.RWMutex
	ratelimit    *ratelimit.Limiter
	db           *storage.DB
	ipbl         *blocklist.IPBlocklist
	geoBl        *geo.Blocker
	asnLookup    *asn.Lookup
	registry     *services.Registry
	// scorer and adaptive are fixed for the Handler's lifetime — no mutex
	// needed at this level, since both already lock internally (same
	// reasoning as why ipbl/geoBl/registry aren't wrapped again here).
	scorer         *threatscore.Scorer
	adaptive       *adaptive.Policy
	trustedProxies []*net.IPNet
	breach         *breach.Checker
	stuffing       *stuffing.Tracker
	sequence       *sequence.Tracker // request order per client (issue #404), outside the registry so Reload keeps it
	clamd          *clamav.Scanner   // nil = no --clamd, uploads never scanned
	gates          gates             // maintenance and waiting room state (issue #198)
	mqttLimits     mqttLimiters      // CONNECT rate per service (issue #406)
}

// ReloadWAF swaps in a freshly built default engine plus any per-service
// override engines without dropping in-flight requests. Both are swapped
// together under one lock so a reload is atomic — requests never see a
// default engine from one generation paired with per-service engines from
// another. Called from the SIGHUP handler in internal/app and whenever WAF rule
// exceptions (global or per-service) change from the admin UI.
func (h *Handler) ReloadWAF(defaultEngine *waf.Engine, byService map[string]*waf.Engine) {
	h.wafMu.Lock()
	h.wafDefault = defaultEngine
	h.wafByService = byService
	h.wafMu.Unlock()
	log.Printf("WAF engine reloaded")
}

// wafEngineFor returns the per-service override engine for serviceName if
// one was built (i.e. the service has at least one per-service rule
// exception), otherwise the shared default engine.
func (h *Handler) wafEngineFor(serviceName string) *waf.Engine {
	h.wafMu.RLock()
	defer h.wafMu.RUnlock()
	if serviceName != "" {
		if e, ok := h.wafByService[serviceName]; ok {
			return e
		}
	}
	return h.wafDefault
}

// ReloadBotProtection swaps the JS challenge configuration at runtime without
// a restart. Pass nil to disable bot protection. Called from the Settings page.
func (h *Handler) ReloadBotProtection(ch *challenge.Challenger) {
	h.challengerMu.Lock()
	h.challenger = ch
	h.challengerMu.Unlock()
	if ch != nil {
		log.Printf("bot protection reloaded (threshold=%d)", ch.Threshold())
	} else {
		log.Printf("bot protection disabled")
	}
}

// ServeChallengePage proxies to the active challenger's page handler, if any.
// Registered as GET /_cz/challenge so the route always exists even when bot
// protection is toggled on/off at runtime.
func (h *Handler) ServeChallengePage(w http.ResponseWriter, r *http.Request) {
	h.challengerMu.RLock()
	ch := h.challenger
	h.challengerMu.RUnlock()
	if ch == nil {
		http.NotFound(w, r)
		return
	}
	ch.ServePage(w, r)
}

// ServeChallengeVerify proxies to the active challenger's verify handler.
func (h *Handler) ServeChallengeVerify(w http.ResponseWriter, r *http.Request) {
	h.challengerMu.RLock()
	ch := h.challenger
	h.challengerMu.RUnlock()
	if ch == nil {
		http.NotFound(w, r)
		return
	}
	ch.ServeVerify(w, r, h.realIP(r))
}

// ServePrivateToken answers the challenge page's Privacy Pass request
// (issue #405). A redeemed token is logged as bot_challenge:privacypass,
// unblocked, for the service of the page's host.
func (h *Handler) ServePrivateToken(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	h.challengerMu.RLock()
	ch := h.challenger
	h.challengerMu.RUnlock()
	if ch == nil {
		http.NotFound(w, r)
		return
	}
	clientIP := h.realIP(r)
	if !ch.ServePrivateToken(w, r, clientIP) {
		return
	}
	appName := unmatchedHostAppName
	if app := h.registry.Match(r.Host, "/"); app != nil {
		appName = app.Name
	}
	h.logChallenged(r, appName, clientIP, http.StatusNoContent, "bot_challenge:privacypass", time.Since(start), reqMeta{RequestID: generateRequestID()})
}

// ServeFingerprintJS serves the vendored FingerprintJS bundle used by the
// challenge page. Registered as GET /_cz/fp.js alongside the other challenge
// routes so it exists regardless of whether bot protection is currently on.
func (h *Handler) ServeFingerprintJS(w http.ResponseWriter, r *http.Request) {
	h.challengerMu.RLock()
	ch := h.challenger
	h.challengerMu.RUnlock()
	if ch == nil {
		http.NotFound(w, r)
		return
	}
	ch.ServeFingerprintJS(w, r)
}

// ReloadRateLimit swaps in a new rate-limit backend without dropping in-flight
// requests. The old backend is stopped after the swap. Pass nil to disable
// rate limiting (the Allow call is skipped for a nil limiter).
func (h *Handler) ReloadRateLimit(backend *ratelimit.Limiter) {
	h.ratelimitMu.Lock()
	old := h.ratelimit
	h.ratelimit = backend
	h.ratelimitMu.Unlock()
	if old != nil {
		old.Stop()
	}
	log.Printf("rate limit backend reloaded")
}

// StopRateLimit stops whichever rate-limit backend is currently active. Call
// this once during process shutdown instead of holding onto the backend
// passed to NewHandler — ReloadRateLimit may have swapped it out any number
// of times since startup, and stopping a stale reference would both panic on
// a backend already stopped by a reload and leak the actually-active one.
func (h *Handler) StopRateLimit() {
	h.ratelimitMu.RLock()
	rl := h.ratelimit
	h.ratelimitMu.RUnlock()
	if rl != nil {
		rl.Stop()
	}
}

// NewHandler builds the proxy pipeline. Pass nil for ch to disable bot
// protection / JS challenge (the default when bot_protection.enabled = false).
func NewHandler(registry *services.Registry, engine *waf.Engine, wafByService map[string]*waf.Engine, db *storage.DB, ipbl *blocklist.IPBlocklist, geoBl *geo.Blocker, rl *ratelimit.Limiter, asnLookup *asn.Lookup, ch *challenge.Challenger, scorer *threatscore.Scorer, adaptivePolicy *adaptive.Policy, trustedProxyCIDRs ...string) *Handler {
	return &Handler{
		wafDefault:     engine,
		wafByService:   wafByService,
		db:             db,
		ipbl:           ipbl,
		geoBl:          geoBl,
		asnLookup:      asnLookup,
		ratelimit:      rl,
		registry:       registry,
		challenger:     ch,
		scorer:         scorer,
		adaptive:       adaptivePolicy,
		trustedProxies: ParseTrustedProxyCIDRs(trustedProxyCIDRs),
		breach:         breach.New(""),
		stuffing:       stuffing.New(),
		sequence:       sequence.New(time.Now()),
	}
}

// SetBreachChecker replaces the leaked-password checker (tests point it at a
// fake range API). Must run before serving.
func (h *Handler) SetBreachChecker(c *breach.Checker) { h.breach = c }

// SetClamd sets the clamd that scans uploads (--clamd, issue #340). Must
// run before serving.
func (h *Handler) SetClamd(s *clamav.Scanner) { h.clamd = s }

// canonicalPath collapses "//" and resolves dot segments, keeping a trailing
// slash. Non-rooted paths ("*" for OPTIONS *) are left alone.
func canonicalPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		return p
	}
	c := path.Clean(p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return c
}

func (h *Handler) Handle(c *echo.Context) error {
	start := time.Now()

	// mark reports how long has elapsed since the last mark (or since start,
	// for the first call) as the given pipeline stage's duration — see
	// metrics.StageDuration. A stage a request never reaches (e.g. WAF, for
	// one blocked earlier) simply never gets an observation, which is the
	// intended behavior: only stages actually executed contribute.
	lastMark := start
	mark := func(stage string) {
		now := time.Now()
		metrics.ObserveStage(stage, now.Sub(lastMark))
		lastMark = now
	}

	r := c.Request()
	w := c.Response()
	w.Header().Set("Server", serverHeader)

	// One canonical path for every check and for the backend (issue #310):
	// "//api/x" or "/z/../api/x" must not step around a "/api" rule while
	// the backend serves it as "/api/x". The WAF still sees the raw
	// RequestURI, so CRS keeps scoring traversal attempts.
	if p := canonicalPath(r.URL.Path); p != r.URL.Path {
		r.URL.Path, r.URL.RawPath = p, ""
	}

	reqID := generateRequestID()
	w.Header().Set("X-Request-ID", reqID)

	clientIP := h.realIP(r)
	app := h.registry.Match(r.Host, r.URL.Path)
	appName := unmatchedHostAppName
	if app != nil {
		appName = app.Name
		// Before every other stage: the canonical host runs the same
		// pipeline, so checking the alias request too would only double it.
		if target := canonicalRedirect(r, app); target != "" {
			code := http.StatusMovedPermanently
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				code = http.StatusPermanentRedirect // keep the method and body
			}
			return c.Redirect(code, target)
		}
	}

	// Enrich once per request — all lookups are in-process memory reads,
	// cached per-connection (see asn.LookupForConn) so a keep-alive
	// connection only pays for the mmdb lookup once.
	asnNum, org := h.asnLookup.LookupForConn(r.RemoteAddr, clientIP)
	tlsVer, tlsCipher, tlsSNI := tlsInfo(r)

	// Bot signal analysis + TLS fingerprints. Analyze is header-only unless
	// the UA claims a trusted crawler, which it verifies against the source.
	botAnalysis := bot.Analyze(r, clientIP, asnNum)
	ja4Fp := tlsFingerprint(r)

	// challengerMu guards live hot-reloads from the Settings page. Fetched
	// before meta so the FingerprintJS visitor ID (bound into the bypass
	// cookie at challenge-solve time) can be logged on every request.
	h.challengerMu.RLock()
	ch := h.challenger
	h.challengerMu.RUnlock()
	visitorID := ""
	if ch != nil {
		visitorID = ch.VisitorID(r, clientIP)
	}

	meta := reqMeta{
		RequestID:  reqID,
		Proto:      r.Proto,
		TLSVersion: tlsVer,
		TLSCipher:  tlsCipher,
		TLSSNI:     tlsSNI,
		ASN:        asnNum,
		Org:        org,
		Query:      r.URL.RawQuery,
		JA4:        ja4Fp,
		H2:         h2Fingerprint(r, clientIP),
		VisitorID:  visitorID,
		BotScore:   botAnalysis.Score,
	}

	// Threat-score-driven adaptive enforcement (issue #16): a pure in-memory
	// read of the client's last-computed composite score (issue #12) plus a
	// pure policy decision from it — no I/O, safe on every request. Reflects
	// that IP's *previous* requests, not this one in flight (threatscore.Scorer
	// updates its cache asynchronously on the log-worker goroutine).
	threatScore := h.scorer.CurrentScore(clientIP)
	adaptiveDecision := h.adaptive.Decide(threatScore)
	mark("enrich")

	// The /_cz/ namespace belongs to the challenge system. Its real routes
	// (GET /_cz/challenge etc.) are registered before the catch-all, so any
	// /_cz/ request landing here is an unregistered method/path combo — e.g.
	// a scanner sending HEAD /_cz/challenge. Redirecting it to the challenge
	// would bounce it straight back to itself in an endless 307 loop, and
	// proxying would leak internal paths to the backend, so 404 outright.
	if strings.HasPrefix(r.URL.Path, "/_cz/") {
		h.logRequest(r, appName, clientIP, "", http.StatusNotFound, &waf.Result{}, time.Since(start), meta)
		return c.NoContent(http.StatusNotFound)
	}

	// Country lookup, and the geo-blocklist verdict for it — computed once
	// up front so it's available both for the hard geo block below and for
	// logging every other outcome (blocked or not) further down.
	blockedByGeo, geoReason, country := h.geoBl.Check(r.RemoteAddr, clientIP, appName)

	// Crawler files (robots.txt, sitemap, llms.txt) skip the IP, geo,
	// challenge and rate-limit stages so any client can read them. The WAF
	// still inspects them (issue #157). A trusted IP (issue #179) skips those
	// stages and the WAF on every path, and never trips a honeypot.
	// Client certificate (issue #191), judged by the Host's policy so an
	// SNI/Host mismatch can't skip it. It is authentication, not filtering,
	// so trusted IPs and open paths are checked too. It also sets the
	// X-Client-Cert-* headers the log and the backend see.
	if cc, ok := h.registry.CheckClientCert(r); ok && cc.Required && !cc.Verified {
		mark("blocklist")
		h.logBlocked(r, appName, clientIP, country, http.StatusForbidden, 0, "mtls_required", time.Since(start), meta)
		return deny(c, http.StatusForbidden, "mtls_required", reqID, map[string]any{"error": "valid client certificate required"})
	}

	trusted := h.registry.Trusted(clientIP)
	crawlerFile := openPath(r)
	open := trusted || crawlerFile

	// 1. IP blocklist — an explicit admin/autoban decision, and 2. geo
	// blocklist below, both checked before the bot-challenge gate. An IP
	// (or country) that's already been decisively blocked has nothing left
	// to prove by solving a JS challenge first: when this check ran *after*
	// the challenge gate, a banned IP with no (or an expired/cleared)
	// bypass cookie just kept getting redirected to /_cz/challenge instead
	// of the expected 403 — logged as repeated unsolved bot_challenge
	// attempts, never as ip_blocked — which reads to an admin as "the ban
	// isn't taking effect" even though the ip_rules entry is entirely
	// correct. This is unlike the WAF check further down, which still runs
	// *after* the challenge gate on purpose (see autoban.go): a brand-new
	// attacker with no block rule yet needs to accumulate unsolved-challenge
	// points before autoban ever creates one.
	blockedByIP, ipReason := h.ipbl.Check(clientIP, appName)
	if blockedByIP && !open {
		mark("blocklist")
		metrics.IPBlockedTotal.WithLabelValues(appName).Inc()
		h.logBlocked(r, appName, clientIP, country, http.StatusForbidden, 0, ipReason, time.Since(start), meta)
		return deny(c, http.StatusForbidden, "ip_blocked", reqID, map[string]any{"error": "access denied"})
	}
	if blockedByGeo && !open {
		mark("blocklist")
		metrics.GeoBlockedTotal.WithLabelValues(appName, country).Inc()
		h.logBlocked(r, appName, clientIP, country, http.StatusForbidden, 0, geoReason, time.Since(start), meta)
		return deny(c, http.StatusForbidden, "geo_blocked", reqID, map[string]any{"error": "access denied", "country": country})
	}
	mark("blocklist")

	// 3. Bot protection: challenge clients based on global setting + per-service
	// override + threat-score-driven adaptive enforcement (issue #16).
	// challenge.Exempt skips the gate for requests that cannot solve it by
	// construction — currently the credential-less web app manifest fetch,
	// which would otherwise 307 on every Android page load and autoban the
	// visitor's own IP (issue #57). Every later stage still applies.
	// A login path (issue #132) is always challenged, even with the
	// service's bot mode off.
	login := services.IsLoginPath(app, r.URL.Path)
	// AI crawler policy (issue #187). Block applies to any client whose UA
	// names the category, verified or not: refusing a spoofer costs nothing.
	// Allow needs a verified crawler, or "ClaudeBot" in a UA would be a pass.
	aiAllowed := false
	if cat := botAnalysis.AICategory; cat != "" && !open {
		switch h.registry.AIAction(app, cat) {
		case bot.AIBlock:
			mark("challenge")
			h.logBlocked(r, appName, clientIP, country, http.StatusForbidden, 0, "ai_crawler_blocked:"+cat, time.Since(start), meta)
			return deny(c, http.StatusForbidden, "ai_crawler_blocked", reqID, map[string]any{"error": "access denied"})
		case bot.AIChallenge:
			if ch != nil && !challenge.Exempt(r.Method, r.URL.Path) && !ch.PassedChallenge(r, clientIP) {
				metrics.BotChallengedTotal.WithLabelValues(appName).Inc()
				mark("challenge")
				return h.challenge(c, ch, appName, clientIP, "ai_crawler_challenge:"+cat, start, meta)
			}
		case bot.AIAllow:
			aiAllowed = botAnalysis.AIVerified
		}
	}
	meta.Exempt = open || botAnalysis.IsTrustedCrawler || aiAllowed
	// A link preview (WhatsApp) can't run the challenge JS and has no
	// verifiable source; it is not Exempt, so autoban still scores it.
	if ch != nil && !open && !botAnalysis.IsTrustedCrawler && !botAnalysis.LinkPreview && !botAnalysis.GoogleService && !aiAllowed && !challenge.Exempt(r.Method, r.URL.Path) {
		svcMode := "inherit"
		if app != nil && app.BotMode != "" {
			svcMode = app.BotMode
		}
		if (svcMode != "off" || login) && !ch.PassedChallenge(r, clientIP) {
			byService := svcMode == "always"
			byBotScore := svcMode != "off" && botAnalysis.Score >= ch.Threshold()
			byAdaptive := svcMode != "off" && adaptiveDecision.ForceChallenge
			if byService || byBotScore || byAdaptive || login {
				metrics.BotChallengedTotal.WithLabelValues(appName).Inc()
				reason := "bot_challenge"
				if login && !byService && !byBotScore {
					reason = "bot_challenge:login"
				} else if !byService && !byBotScore {
					// The only reason this fired is the adaptive policy —
					// tag it distinctly so it's visible in the logs, same
					// Action-string convention as every other decision here.
					reason = "bot_challenge:adaptive"
				}
				// Solved before, from another IP or past the pass TTL: a
				// phone tab coming back, not a scanner (issue #345).
				if ch.HeldPass(r) {
					reason = "bot_challenge:returning"
				}
				mark("challenge")
				return h.challenge(c, ch, appName, clientIP, reason, start, meta)
			}
		}
	}
	mark("challenge")

	// 4. Rate limit — cheap per-IP throttle, before WAF inspection.
	// Scaled by threat-score-driven adaptive enforcement (issue #16) when
	// enabled; adaptiveDecision.RateScale is 1.0 (no-op) otherwise.
	h.ratelimitMu.RLock()
	rlBackend := h.ratelimit
	h.ratelimitMu.RUnlock()
	rlKey := ratelimit.ClientKey(clientIP)
	var rlRes ratelimit.Result
	if rlBackend != nil && !open {
		rlRes = rlBackend.AllowScaled(rlKey, adaptiveDecision.RateScale)
	} else {
		rlRes = ratelimit.Result{Allowed: true}
	}
	setRateLimitHeaders(c.Response().Header(), rlRes)
	if !rlRes.Allowed {
		mark("ratelimit")
		metrics.RateLimitedTotal.WithLabelValues(appName).Inc()
		rlReason := "rate_limited"
		if adaptiveDecision.RateScale != 1.0 {
			rlReason = "rate_limited:adaptive"
		}
		h.logBlocked(r, appName, clientIP, country, http.StatusTooManyRequests, 0, rlReason, time.Since(start), meta)
		secs := int(rlRes.RetryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		c.Response().Header().Set("Retry-After", strconv.Itoa(secs))
		return deny(c, http.StatusTooManyRequests, "rate_limited", reqID, map[string]any{"error": "too many requests"})
	}

	// tooMany answers 429 for a per-service, per-path or login limit.
	tooMany := func(res ratelimit.Result, reason string) error {
		mark("ratelimit")
		setRateLimitHeaders(c.Response().Header(), res)
		metrics.RateLimitedTotal.WithLabelValues(appName).Inc()
		h.logBlocked(r, appName, clientIP, country, http.StatusTooManyRequests, 0, reason, time.Since(start), meta)
		c.Response().Header().Set("Retry-After", strconv.Itoa(max(1, int(res.RetryAfter.Seconds()))))
		return deny(c, http.StatusTooManyRequests, "rate_limited", reqID, map[string]any{"error": "too many requests"})
	}

	// allowPath counts the request against pathRule (stage 4.55).
	var pathRule *services.RateRule
	allowPath := func(sub string) error {
		pRes := pathRule.Allow(r, rlKey, sub)
		setRateLimitHeaders(c.Response().Header(), pRes)
		if !pRes.Allowed {
			return tooMany(pRes, "rate_limited:path "+pathRule.Text)
		}
		return nil
	}

	// 4.5 Per-service rate limit — only if the matched service has its own limit.
	if app != nil && !open {
		svRes := h.registry.AllowService(app.Name, rlKey)
		setRateLimitHeaders(c.Response().Header(), svRes)
		if !svRes.Allowed {
			return tooMany(svRes, "rate_limited")
		}
		// 4.55 Per-path rate limit (issue #280), matched on the service
		// path; the rule goes in the action so the log row shows it.
		path := r.URL.Path
		if app.Prefix != "" && services.PrefixMatch(path, app.Prefix) {
			path = services.StripPrefix(path, app.Prefix)
		}
		// A rule keyed on the JWT subject waits for stage 4.8 (issue #399).
		if pathRule = h.registry.MatchPath(app.Name, r.Method, path); pathRule != nil && pathRule.Key != "jwt:sub" {
			if err := allowPath(""); err != nil {
				return err
			}
			pathRule = nil
		}
	}
	// 4.6 Login protection (issue #132): a strict limit on submissions only,
	// so loading or reloading the login page is never what trips it.
	if login && !trusted && r.Method != http.MethodGet && r.Method != http.MethodHead {
		if lRes := h.registry.AllowLogin(app.Name, rlKey); !lRes.Allowed {
			return tooMany(lRes, "rate_limited:login")
		}
	}
	mark("ratelimit")

	// 4.7 Maintenance mode and waiting room (issue #198): after the
	// blocklists, challenge and rate limits, so a banned client still gets
	// 403 and bots never take a queue slot; before the WAF and the backend.
	if app != nil && !open {
		if reason, err := h.gate(c, app, rlKey, botAnalysis.IsTrustedCrawler, reqID); reason != "" {
			mark("gate")
			// Logged unblocked: a queued browser polls every few seconds,
			// and blocked rows would count against its JA4 fingerprint.
			h.logChallenged(r, appName, clientIP, responseStatus(c), reason, time.Since(start), meta)
			return err
		}
	}

	// 4.8 Edge JWT check (issue #279). Authentication, so trusted IPs are
	// checked too, like mTLS; open paths stay public.
	var jwtv *jwtauth.Verifier
	var jwtSub string
	jwtFailed := false
	if app != nil && !crawlerFile {
		jwtv = h.registry.JWT(app.Name)
	}
	if jwtv != nil {
		path := r.URL.Path
		if app.Prefix != "" && services.PrefixMatch(path, app.Prefix) {
			path = services.StripPrefix(path, app.Prefix)
		}
		if jwtv.Protects(path) {
			var err error
			if jwtSub, err = jwtv.Verify(r); err != nil {
				jwtFailed, jwtSub = true, ""
				if jwtv.Enforce() {
					mark("jwt")
					h.logBlocked(r, appName, clientIP, country, http.StatusUnauthorized, 0, "jwt_invalid", time.Since(start), meta)
					c.Response().Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
					return deny(c, http.StatusUnauthorized, "jwt_invalid", reqID, map[string]any{"error": "valid bearer token required"})
				}
			}
		}
	}

	if pathRule != nil {
		if err := allowPath(jwtSub); err != nil {
			return err
		}
	}

	// 4.85 Sequence rules (issue #404): a request the service lists needs an
	// earlier one from the same client, which is recorded after a 2xx/3xx
	// answer below. Trusted IPs and open paths skip it.
	var seqRules []sequence.Rule
	var seqClient, seqPath string
	seqFailed := false
	if app != nil && !open && app.Sequence.Mode != "" {
		seqRules = h.registry.Sequence(app.Name)
	}
	if seqRules != nil {
		seqPath = r.URL.Path
		if app.Prefix != "" && services.PrefixMatch(seqPath, app.Prefix) {
			seqPath = services.StripPrefix(seqPath, app.Prefix)
		}
		seqClient = sequenceClient(jwtSub, visitorID, rlKey)
		if h.sequence.Check(app.ID, seqRules, seqClient, r.Method, seqPath, time.Now()) != nil {
			if app.Sequence.Mode == "enforce" {
				mark("sequence")
				h.logBlocked(r, appName, clientIP, country, http.StatusForbidden, 0, "sequence_violation", time.Since(start), meta)
				return deny(c, http.StatusForbidden, "sequence_violation", reqID, map[string]any{"error": "request out of order"})
			}
			seqFailed = true
		}
	}

	// 4.9 Request policy (issue #282): methods, Content-Types and body size
	// the service accepts, before the WAF spends time on the body. Trusted
	// IPs skip it like the WAF.
	policyFailed := false
	if app != nil && !open && app.Policy.Mode != "" {
		status := services.CheckRequestPolicy(app.Policy, r)
		enforce := app.Policy.Mode == "enforce"
		if status != 0 && enforce {
			mark("policy")
			h.logBlocked(r, appName, clientIP, country, status, 0, "policy_violation", time.Since(start), meta)
			return deny(c, status, "policy_violation", reqID, map[string]any{"error": http.StatusText(status)})
		}
		policyFailed = status != 0
		// A body of unknown length is capped as it streams: the WAF's read
		// or the proxy's copy fails once it passes the limit.
		if enforce && app.Policy.MaxBodyKiB > 0 && r.ContentLength < 0 {
			r.Body = http.MaxBytesReader(c.Response(), r.Body, int64(app.Policy.MaxBodyKiB)<<10)
		}
	}

	// 5. WAF — deep inspection of headers + body. Per-service override engine
	// (if this service has its own rule exceptions) takes precedence over
	// the shared default.
	engine := h.wafEngineFor(appName)
	checkOpts := waf.CheckOptions{}
	if app != nil {
		checkOpts.AllowLargeJavaScriptUploads = app.AllowLargeJSUploads
		checkOpts.MultipartLimit = int64(app.MultipartLimitMB) << 20
		if app.Prefix != "" && services.PrefixMatch(r.URL.Path, app.Prefix) {
			checkOpts.Path = services.StripPrefix(r.URL.Path, app.Prefix)
		}
		checkOpts.StreamBody = h.registry.StreamBody(app.Name, r.Method, cmp.Or(checkOpts.Path, r.URL.Path))
	}
	checkOpts.SetReadDeadline = http.NewResponseController(c.Response()).SetReadDeadline
	result := &waf.Result{}
	var err error
	if !trusted {
		result, err = engine.CheckWithOptions(r, clientIP, checkOpts)
	}
	if errors.Is(err, waf.ErrBodyTimeout) {
		// Slow body (#272). Not logged or scored: a slow link is not an attack
		// signal by itself. The connection can't be reused past its deadline.
		mark("waf")
		metrics.RecordRequest(appName, strconv.Itoa(http.StatusRequestTimeout), time.Since(start).Seconds())
		c.Response().Header().Set("Connection", "close")
		return c.JSON(http.StatusRequestTimeout, map[string]string{"error": "request body timeout"})
	}
	if errors.Is(err, waf.ErrBodyRead) {
		mark("waf")
		metrics.RecordRequest(appName, strconv.Itoa(http.StatusBadRequest), time.Since(start).Seconds())
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "incomplete request body"})
	}
	if errors.Is(err, waf.ErrBusy) {
		// Too many large bodies being inspected at once (#261). Logged
		// unblocked so shed clients are never scored by autoban.
		mark("waf")
		metrics.RecordRequest(appName, strconv.Itoa(http.StatusServiceUnavailable), time.Since(start).Seconds())
		h.logChallenged(r, appName, clientIP, http.StatusServiceUnavailable, "waf_busy", time.Since(start), meta)
		c.Response().Header().Set("Retry-After", "1")
		return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "busy, retry shortly"})
	}
	if err != nil {
		mark("waf")
		log.Printf("waf error: %v", err)
		metrics.RecordRequest(appName, strconv.Itoa(http.StatusInternalServerError), time.Since(start).Seconds())
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
	if result.Blocked {
		mark("waf")
		status := result.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		metrics.WAFBlockedTotal.WithLabelValues(appName, result.Action).Inc()
		h.logBlockedMatched(r, appName, clientIP, country, status, result.RuleID, result.Action, result.Matched, time.Since(start), meta)
		return deny(c, status, "waf_rule", reqID, map[string]any{"error": "request blocked", "rule_id": result.RuleID})
	}
	mark("waf")

	// 5.5 Leaked password check (issue #188), login paths only. After the
	// WAF, which has already buffered a form/JSON body; fails open.
	leaked := login && !trusted && app.BreachAction != "" && h.leakedPassword(r, app)
	if leaked {
		if app.BreachAction == "block" {
			h.logBlocked(r, appName, clientIP, country, http.StatusForbidden, 0, "leaked_password:block", time.Since(start), meta)
			return deny(c, http.StatusForbidden, "leaked_password", reqID, map[string]any{"error": "password found in a data breach"})
		}
		hit := *result // may be the verdict cache's shared copy
		hit.Action = "leaked_password:log"
		result = &hit
	}
	// 5.55 Credential stuffing (issue #400): failed logins counted per
	// username and per service across every IP. Over a limit, a login needs
	// a challenge solved since the limit was reached. Without bot protection
	// there is no challenge to send, so it is only logged.
	stuffOn := login && !trusted && app.Stuffing.Mode != "" && r.Method != http.MethodGet && r.Method != http.MethodHead
	var stuffUser string
	var stuffCfg stuffing.Config
	if stuffOn {
		stuffCfg = stuffingConfig(app.Stuffing)
		stuffUser = loginUser(r, app.Stuffing.UserFields)
		if since, scope := h.stuffing.Flagged(app.ID, stuffUser, stuffCfg, time.Now()); !since.IsZero() {
			reason := "credential_stuffing:" + scope
			if app.Stuffing.Mode == "enforce" && ch != nil {
				if !ch.PassedSince(r, clientIP, since) {
					return h.challenge(c, ch, appName, clientIP, reason, start, meta)
				}
			} else if result.Action == "" {
				hit := *result
				hit.Action = reason + ":log"
				result = &hit
			}
		}
	}
	// 5.6 Malware scan (issue #340): file parts of a multipart body the WAF
	// already holds in full go to clamd. Fails open: an error lets the
	// upload through, logged as malware_scan_error.
	if app != nil && app.MalwareScan != "" && !trusted && h.clamd != nil {
		ct := r.Header.Get("Content-Type")
		if buf, ok := r.Body.(*waf.Buffered); ok && strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
			sig, err := h.clamd.ScanMultipart(r.Context(), ct, buf.Bytes())
			action := ""
			switch {
			case err != nil:
				metrics.ClamdErrors.Inc()
				action = "malware_scan_error"
			case sig != "" && app.MalwareScan == "block":
				mark("malware")
				h.logBlocked(r, appName, clientIP, country, http.StatusForbidden, 0, "malware_upload "+sig, time.Since(start), meta)
				return deny(c, http.StatusForbidden, "malware_upload", reqID, map[string]any{"error": "upload contains malware"})
			case sig != "":
				action = "malware_upload:log " + sig
			}
			if action != "" && result.Action == "" {
				hit := *result
				hit.Action = action
				result = &hit
			}
			mark("malware")
		}
	}
	// 5.7 Login add-ons (internal/ext), e.g. account takeover defense.
	if login && !trusted && ext.OnLogin != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		if v := ext.OnLogin(r, loginBody(r), appName, clientIP); v != nil {
			if v.Status != 0 {
				mark("login")
				h.logBlocked(r, appName, clientIP, country, v.Status, 0, v.Action, time.Since(start), meta)
				return c.Blob(v.Status, v.ContentType, v.Body)
			}
			if v.Action != "" && result.Action == "" {
				hit := *result
				hit.Action = v.Action
				result = &hit
			}
		}
	}
	if seqFailed && result.Action == "" {
		hit := *result
		hit.Action = "sequence_violation:log"
		result = &hit
	}
	if policyFailed && result.Action == "" {
		hit := *result
		hit.Action = "policy_violation:log"
		result = &hit
	}
	if jwtFailed && result.Action == "" {
		hit := *result
		hit.Action = "jwt_invalid:log"
		result = &hit
	}

	// 6. Proxy to backend.
	if app == nil {
		mark("proxy")
		h.logRequest(r, appName, clientIP, country, http.StatusBadGateway, h.honeypot(clientIP, r.URL.Path, http.StatusNotFound, result), time.Since(start), meta)
		return c.JSON(http.StatusBadGateway, map[string]string{
			"error": fmt.Sprintf("no backend configured for host %q", r.Host),
		})
	}
	rp, ok := h.registry.Proxy(app.Name)
	if !ok {
		mark("proxy")
		h.logRequest(r, appName, clientIP, country, http.StatusBadGateway, result, time.Since(start), meta)
		return c.JSON(http.StatusBadGateway, map[string]string{"error": "proxy not initialised"})
	}

	// Avoid double-sending Server: httputil.ReverseProxy copies the
	// backend's response headers with Header.Add (not Set), so the value we
	// set above would duplicate alongside the one ModifyResponse sets from
	// the backend's response. Clear it here and let ModifyResponse own it.
	w.Header().Del("Server")

	// Prefix-matched services route by path, and the backend is generally
	// written assuming it's mounted at "/" (it has no idea what prefix the
	// proxy used to find it) — so strip the prefix before forwarding, same
	// as nginx's "location /foo/ { proxy_pass http://backend/; }". Host
	// matches are virtual hosting, not path routing, so the path is left
	// untouched for those. Restore the original path before logging so the
	// admin UI shows what the client actually requested.
	originalPath := r.URL.Path
	if app.Prefix != "" && services.PrefixMatch(r.URL.Path, app.Prefix) {
		r.URL.Path = services.StripPrefix(r.URL.Path, app.Prefix)
		r.URL.RawPath = ""
	}

	if app.APILearn {
		meta.LearnID, meta.LearnPath, meta.LearnType = app.ID, r.URL.Path, r.Header.Get("Content-Type")
	}
	rw := &responseWriter{ResponseWriter: w, status: http.StatusOK}
	// A clone, so the request log keeps the headers the client really sent.
	out := r.Clone(r.Context())
	forwardClientIP(out, clientIP)
	if app.BreachAction != "" {
		// Only Palisade sets it, so the backend can force a password reset.
		out.Header.Del(leakedPasswordHeader)
		if leaked {
			out.Header.Set(leakedPasswordHeader, "1")
		}
	}
	if jwtv != nil {
		// Only Palisade sets it, and only from a verified token.
		out.Header.Del(jwtauth.SubjectHeader)
		if jwtSub != "" {
			out.Header.Set(jwtauth.SubjectHeader, jwtSub)
		}
	}
	// Response inspection (issue #192): CRS's outbound rules over the
	// backend's text response, before any of it reaches the client.
	leakRule := 0
	var check func(*http.Request, *http.Response) (string, bool)
	if ext.ResponseCheck != nil && !trusted {
		check = ext.ResponseCheck(app.Name) //nolint:bodyclose // returns a check, not a response
	}
	extAction, extBlock := "", false
	if (app.ResponseInspect != "" || check != nil) && !trusted {
		out = services.WithResponseHook(out, func(resp *http.Response) error {
			if app.ResponseInspect != "" {
				leakRule = engine.CheckResponse(r, clientIP, resp)
				if leakRule != 0 && app.ResponseInspect == "block" {
					w.Header().Set("X-WAF-Block-Reason", "response_leak")
					return services.ErrResponseBlocked
				}
			}
			if check != nil {
				extAction, extBlock = check(r, resp)
				if extBlock {
					w.Header().Set("X-WAF-Block-Reason", strings.SplitN(extAction, ":", 2)[0])
					return services.ErrResponseBlocked
				}
			}
			return nil
		})
	}
	if app.WebSocket.Mode != "" && !trusted && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		rw.wrap = h.inspectWebSocket(r, out, originalPath, app, engine, appName, clientIP, country, start, meta)
	}
	rp.ServeHTTP(rw, out)
	mark("proxy")
	if seqRules != nil && rw.status < 400 {
		h.sequence.Done(app.ID, seqRules, seqClient, r.Method, seqPath, time.Now())
	}
	if stuffOn && loginFailed(app.Stuffing, rw.status, w.Header().Get("Location")) {
		h.stuffing.Fail(app.ID, stuffUser, stuffCfg, time.Now())
	}
	r.URL.Path = originalPath
	if leakRule != 0 {
		if app.ResponseInspect == "block" {
			metrics.WAFBlockedTotal.WithLabelValues(appName, "response_leak").Inc()
			h.logBlocked(r, appName, clientIP, country, rw.status, leakRule, "response_leak:block", time.Since(start), meta)
			return nil
		}
		hit := *result // may be the verdict cache's shared copy
		hit.RuleID, hit.Action = leakRule, "response_leak:log"
		result = &hit
	} else if extAction != "" {
		if extBlock {
			metrics.WAFBlockedTotal.WithLabelValues(appName, strings.SplitN(extAction, ":", 2)[0]).Inc()
			h.logBlocked(r, appName, clientIP, country, rw.status, 0, extAction, time.Since(start), meta)
			return nil
		}
		hit := *result // may be the verdict cache's shared copy
		hit.RuleID, hit.Action = 0, extAction
		result = &hit
	}
	if h.registry.Cached(app.Name) {
		// Set by the VCL's vcl_deliver; only trusted on the Varnish path,
		// where it always overwrites anything the backend sent.
		meta.CacheStatus = w.Header().Get("X-Cache")
		if meta.CacheStatus != "" {
			metrics.CacheResultsTotal.WithLabelValues(appName, strings.ToLower(meta.CacheStatus)).Inc()
		}
	}
	h.logRequest(r, appName, clientIP, country, rw.status, h.honeypot(clientIP, originalPath, rw.status, result), time.Since(start), meta)
	return nil
}

// leakedPasswordHeader tells the backend a login used a breached password.
const leakedPasswordHeader = "X-Palisade-Leaked-Password" //nolint:gosec // G101: a header name, not a credential

// breachBodyLimit caps how much of a login body is read for the password.
const breachBodyLimit = 64 << 10

// leakedPassword reports whether r's password (Basic auth, or a form/JSON
// body field) is in a known breach. The body is restored for the proxy; it
// is normally already in memory from the WAF. A failed lookup counts as not
// leaked, so an HIBP outage never blocks a login.
func (h *Handler) leakedPassword(r *http.Request, app *storage.Service) bool {
	pw := breach.Password(r, loginBody(r), app.BreachFields)
	if pw == "" {
		return false
	}
	leaked, _ := h.breach.Leaked(r.Context(), pw)
	return leaked
}

// loginBody returns a form or JSON login body, up to breachBodyLimit. A body
// the WAF holds is read in place; any other is read and put back for the
// proxy. nil for other types or a failed read.
func loginBody(r *http.Request) []byte {
	ct := r.Header.Get("Content-Type")
	if r.Body == nil || r.Body == http.NoBody || (!strings.Contains(ct, "form-urlencoded") && !strings.Contains(ct, "json")) {
		return nil
	}
	if buf, ok := r.Body.(*waf.Buffered); ok {
		return buf.Bytes()
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, breachBodyLimit))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
	if err != nil {
		return nil
	}
	return b
}

// loginUser returns the username a login carries: HTTP Basic auth first,
// else the first of fields (stuffing.DefaultFields when empty) in the body.
func loginUser(r *http.Request, fields []string) string {
	if u, _, ok := r.BasicAuth(); ok && u != "" {
		return u
	}
	if len(fields) == 0 {
		fields = stuffing.DefaultFields
	}
	return breach.Field(r, loginBody(r), fields)
}

func stuffingConfig(s storage.Stuffing) stuffing.Config {
	return stuffing.Config{UserLimit: s.UserLimit, ServiceLimit: s.ServiceLimit, Window: time.Duration(max(s.WindowMins, 1)) * time.Minute}
}

// loginFailed reports whether the backend's answer to a login is a failure:
// one of the service's failure statuses, or a redirect whose Location
// contains its failure location.
func loginFailed(s storage.Stuffing, status int, location string) bool {
	if s.FailLocation != "" && status >= 300 && status < 400 && strings.Contains(location, s.FailLocation) {
		return true
	}
	return slices.Contains(s.FailStatus, status)
}

// openPaths are the files crawlers and AI agents read to learn about a site,
// so they must be readable by every client, banned or not.
var openPaths = map[string]bool{
	"/robots.txt":        true,
	"/sitemap.xml":       true,
	"/sitemap_index.xml": true,
	"/llms.txt":          true,
}

// openPath reports whether r is a plain fetch of one of openPaths. Only a
// bodiless GET/HEAD with no query qualifies; anything else at that path takes
// the normal pipeline. The WAF inspects open paths too.
func openPath(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		openPaths[r.URL.Path] && r.URL.RawQuery == "" &&
		r.ContentLength == 0
}

// honeypot tags a request for a honeypot path that nothing served (issue
// #130) with the "honeypot" action, which autoban bans on the first hit.
// Only a 404 counts, so a path a backend really serves (/wp-login.php on a
// WordPress site) can never fire however the list is set. An unmatched host
// has no backend to serve anything, so its caller passes 404. A trusted IP
// never fires one.
func (h *Handler) honeypot(clientIP, path string, status int, result *waf.Result) *waf.Result {
	if status != http.StatusNotFound || !h.registry.Honeypot(path) || h.registry.Trusted(clientIP) {
		return result
	}
	hit := *result // may be the verdict cache's shared copy
	hit.Action = "honeypot"
	return &hit
}

// ── Logging helpers ───────────────────────────────────────────────────────────

// reqMeta holds per-request enrichment fields computed once at the top of
// Handle() and reused by all logging call-sites.
type reqMeta struct {
	RequestID   string
	Proto       string
	TLSVersion  string
	TLSCipher   string
	TLSSNI      string
	ASN         uint
	Org         string
	Query       string
	JA4         string
	H2          string
	VisitorID   string
	BotScore    int
	CacheStatus string
	Exempt      bool // response status never scores in autoban (issue #193)
	// Endpoint discovery (issue #398): the service id, its prefix-stripped
	// path and the request's Content-Type, for a service learning endpoints.
	LearnID   int
	LearnPath string
	LearnType string
}

func (h *Handler) logRequest(r *http.Request, appName, clientIP, country string, status int, wafResult *waf.Result, dur time.Duration, m reqMeta) {
	h.writeLog(storage.RequestLog{
		Timestamp:    time.Now().UTC(),
		AppName:      appName,
		RealIP:       clientIP,
		ProxyIP:      proxyIP(r),
		Country:      country,
		Method:       r.Method,
		Host:         r.Host,
		Path:         r.URL.Path,
		Query:        m.Query,
		Status:       status,
		Blocked:      wafResult.Blocked,
		RuleID:       wafResult.RuleID,
		Action:       wafResult.Action,
		UserAgent:    r.UserAgent(),
		Duration:     dur.Milliseconds(),
		HeadersJSON:  captureHeaders(r),
		RequestID:    m.RequestID,
		Proto:        m.Proto,
		TLSVersion:   m.TLSVersion,
		TLSCipher:    m.TLSCipher,
		TLSSNI:       m.TLSSNI,
		ASN:          m.ASN,
		Org:          m.Org,
		JA4:          m.JA4,
		H2:           m.H2,
		VisitorID:    m.VisitorID,
		BotScore:     m.BotScore,
		CacheStatus:  m.CacheStatus,
		MatchedRules: matchedJSON(wafResult.Matched),
		Exempt:       m.Exempt,
		ServiceID:    m.LearnID,
		APIPath:      m.LearnPath,
		ContentType:  m.LearnType,
	})
}

// matchedJSON encodes the rules behind a WAF block for the request log.
func matchedJSON(m []waf.Matched) string {
	if len(m) == 0 {
		return ""
	}
	b, _ := json.Marshal(m) // ints and strings: cannot fail
	return string(b)
}

func (h *Handler) logBlocked(r *http.Request, appName, clientIP, country string, status, ruleID int, reason string, dur time.Duration, m reqMeta) {
	h.logBlockedMatched(r, appName, clientIP, country, status, ruleID, reason, nil, dur, m)
}

// logBlockedMatched is logBlocked for a WAF block, with the rules that led to
// it (issue #395).
func (h *Handler) logBlockedMatched(r *http.Request, appName, clientIP, country string, status, ruleID int, reason string, matched []waf.Matched, dur time.Duration, m reqMeta) {
	h.writeLog(storage.RequestLog{
		Timestamp:   time.Now().UTC(),
		AppName:     appName,
		RealIP:      clientIP,
		ProxyIP:     proxyIP(r),
		Country:     country,
		Method:      r.Method,
		Host:        r.Host,
		Path:        r.URL.Path,
		Query:       m.Query,
		Status:      status,
		Blocked:     true,
		RuleID:      ruleID,
		Action:      reason,
		UserAgent:   r.UserAgent(),
		Duration:    dur.Milliseconds(),
		HeadersJSON: captureHeaders(r),
		RequestID:   m.RequestID,
		Proto:       m.Proto,
		TLSVersion:  m.TLSVersion,
		TLSCipher:   m.TLSCipher,
		TLSSNI:      m.TLSSNI,
		ASN:         m.ASN,
		Org:         m.Org,
		JA4:         m.JA4,
		H2:          m.H2,
		VisitorID:   m.VisitorID,
		BotScore:    m.BotScore,
		// Set for a WAF block only.
		MatchedRules: matchedJSON(matched),
	})
}

// challenge answers a request the gate challenges and logs it (issue
// #314). A page navigation is redirected to the challenge page. A fetch or
// XHR can never run the challenge (following the redirect hands the app an
// HTML page), so it gets a JSON 403 with the page to open instead, set to
// return to the page that made the call.
func (h *Handler) challenge(c *echo.Context, ch *challenge.Challenger, appName, clientIP, reason string, start time.Time, meta reqMeta) error {
	r := c.Request()
	if !apiCall(r) {
		h.logChallenged(r, appName, clientIP, http.StatusTemporaryRedirect, reason, time.Since(start), meta)
		return c.Redirect(http.StatusTemporaryRedirect, ch.ChallengeURL(r.RequestURI))
	}
	h.logChallenged(r, appName, clientIP, http.StatusForbidden, reason, time.Since(start), meta)
	back := "/"
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Host == r.Host && strings.HasPrefix(ref.Path, "/") {
		back = ref.RequestURI()
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusForbidden, map[string]string{
		"error":         "challenge_required",
		"challenge_url": ch.ChallengeURL(back),
		"request_id":    meta.RequestID,
	})
}

// apiCall reports whether r is a script's request rather than a page
// navigation: Sec-Fetch-Mode says so in every current browser; without it,
// an Accept that prefers JSON or the XHR header does.
func apiCall(r *http.Request) bool {
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" {
		return m != "navigate"
	}
	if r.Header.Get("X-Requested-With") == "XMLHttpRequest" {
		return true
	}
	accept := r.Header.Get("Accept")
	return strings.HasPrefix(accept, "application/json") || (strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html"))
}

// logChallenged logs a bot challenge (307, or 403 to an API call) without marking it as
// Blocked. A challenge is not a definitive deny — the browser solves the JS
// PoW and proceeds normally — so it should not trigger blocked notifications
// or inflate the blocked-request counters. reason is "bot_challenge" for a
// normal challenge or "bot_challenge:adaptive" when issue #16's adaptive
// enforcement forced it; BotStats.ChallengedToday and friends match both via
// `action LIKE 'bot_challenge%'`.
func (h *Handler) logChallenged(r *http.Request, appName, clientIP string, status int, reason string, dur time.Duration, m reqMeta) {
	h.writeLog(storage.RequestLog{
		Timestamp:   time.Now().UTC(),
		AppName:     appName,
		RealIP:      clientIP,
		ProxyIP:     proxyIP(r),
		Method:      r.Method,
		Host:        r.Host,
		Path:        r.URL.Path,
		Query:       m.Query,
		Status:      status,
		Blocked:     false,
		Action:      reason,
		UserAgent:   r.UserAgent(),
		Duration:    dur.Milliseconds(),
		HeadersJSON: captureHeaders(r),
		RequestID:   m.RequestID,
		Proto:       m.Proto,
		TLSVersion:  m.TLSVersion,
		TLSCipher:   m.TLSCipher,
		TLSSNI:      m.TLSSNI,
		ASN:         m.ASN,
		Org:         m.Org,
		JA4:         m.JA4,
		H2:          m.H2,
		VisitorID:   m.VisitorID,
		BotScore:    m.BotScore,
	})
}

// writeLog must not block on the database — QueueRequest hands the entry to
// a background worker (see storage.DB.runLogWorker) so a slow or contended
// write never holds open the HTTP connection of the request that caused it.
// Autoban and threat score see the entry before the insert; broadcasting to
// the live-log SSE stream happens after it, so rows carry their real row ID.
func (h *Handler) writeLog(entry storage.RequestLog) {
	metrics.RecordRequest(entry.AppName, strconv.Itoa(entry.Status), float64(entry.Duration)/1000)
	if h.db != nil {
		h.db.QueueRequest(entry)
	}
}

// ── Rate limit headers ────────────────────────────────────────────────────────

// setRateLimitHeaders adds CZ-RateLimit-* informational headers to the
// response. Skipped silently when the limiter is disabled (Limit == 0) so
// services without a rate limit don't get misleading zero-value headers.
func setRateLimitHeaders(h http.Header, res ratelimit.Result) {
	if res.Limit <= 0 {
		return
	}
	h.Set("CZ-RateLimit-Limit", strconv.FormatFloat(res.Limit, 'f', -1, 64))
	h.Set("CZ-RateLimit-Burst", strconv.Itoa(res.Burst))
	h.Set("CZ-RateLimit-Remaining", strconv.Itoa(res.Remaining))
}

// ── Request enrichment helpers ────────────────────────────────────────────────

// generateRequestID returns a 16-char random hex string used as a per-request
// correlation ID (X-Request-ID response header + stored in the DB).
func generateRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// tlsInfo extracts the negotiated TLS version, cipher suite name, and SNI
// from the request's TLS state. All three are empty strings for plain HTTP
// or when TLS is terminated upstream (e.g., Cloudflare).
func tlsInfo(r *http.Request) (version, cipher, sni string) {
	if r.TLS == nil {
		return "", "", ""
	}
	switch r.TLS.Version {
	case tls.VersionTLS13:
		version = "TLS 1.3"
	case tls.VersionTLS12:
		version = "TLS 1.2"
	case tls.VersionTLS11:
		version = "TLS 1.1"
	case tls.VersionTLS10:
		version = "TLS 1.0"
	default:
		version = fmt.Sprintf("0x%04x", r.TLS.Version)
	}
	cipher = tls.CipherSuiteName(r.TLS.CipherSuite)
	sni = r.TLS.ServerName
	return
}

// ── IP / header helpers ───────────────────────────────────────────────────────

// proxyIP returns the raw TCP peer address (host only, no port).
// When the WAF sits behind Cloudflare this is a CF edge node IP, not the
// real client — real client IP is resolved separately by realIP().
func proxyIP(r *http.Request) string {
	return socketPeerIP(r.RemoteAddr)
}

// hop-by-hop headers that must not be forwarded and carry no diagnostic value.
var hopByHop = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

// credentialHeaders are logged with their value masked: request logs are
// readable from the admin UI and copied into backups, so they must never
// hold a live session or token (issue #153).
var credentialHeaders = map[string]bool{
	"Authorization": true,
	"Cookie":        true,
	"X-Api-Key":     true,
	"X-Auth-Token":  true,
}

// captureHeaders serialises all non-hop-by-hop request headers to a compact
// JSON object. Multiple values for the same header are joined with ", ".
func captureHeaders(r *http.Request) string {
	m := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		switch {
		case hopByHop[k]:
			continue
		case credentialHeaders[k]:
			m[k] = "[redacted]"
		default:
			m[k] = strings.Join(v, ", ")
		}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// ── Real IP ───────────────────────────────────────────────────────────────────

// Cloudflare's published IP ranges (https://www.cloudflare.com/ips/).
// CF-Connecting-IP is only trusted when RemoteAddr falls within these ranges;
// requests that reach the origin directly cannot spoof the header.
var cfCIDRs []*net.IPNet

func init() {
	for _, cidr := range []string{
		// IPv4 — https://www.cloudflare.com/ips-v4
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		// IPv6 — https://www.cloudflare.com/ips-v6
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	} {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil {
			cfCIDRs = append(cfCIDRs, network)
		}
	}
}

// tlsFingerprint returns the client's JA4 TLS fingerprint. Cloudflare's
// Cf-Ja4 header wins, but only when the socket peer is a Cloudflare IP, like
// CF-Connecting-IP (issue #160); anyone else could send it. Otherwise the
// per-connection store populated at TLS handshake time is used.
func tlsFingerprint(r *http.Request) string {
	if isCloudflareIP(socketPeerIP(r.RemoteAddr)) {
		if fp := r.Header.Get("Cf-Ja4"); fp != "" {
			return fp
		}
	}
	return ja4pkg.Get(r.RemoteAddr)
}

// h2Fingerprint returns the client's HTTP/2 fingerprint (issue #401): only
// for HTTP/2 straight from the client, since behind Cloudflare or a trusted
// proxy the connection, and so its preface, is the proxy's.
func h2Fingerprint(r *http.Request, clientIP string) string {
	if r.ProtoMajor != 2 || socketPeerIP(r.RemoteAddr) != clientIP {
		return ""
	}
	return h2fp.Get(r.RemoteAddr)
}

func isCloudflareIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, cidr := range cfCIDRs {
		if cidr.Contains(parsed) {
			return true
		}
	}
	return false
}

// ParseTrustedProxyCIDRs parses --trusted-proxies, logging and skipping
// invalid entries. A bare IP is a single-address range.
func ParseTrustedProxyCIDRs(cidrs []string) []*net.IPNet {
	trusted := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		if ip := net.ParseIP(cidr); ip != nil {
			if ip.To4() != nil {
				cidr += "/32"
			} else {
				cidr += "/128"
			}
		}
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			log.Printf("trusted proxy: ignoring invalid CIDR %q: %v", cidr, err)
			continue
		}
		trusted = append(trusted, network)
	}
	return trusted
}

func (h *Handler) realIP(r *http.Request) string {
	return ClientIP(r, h.trustedProxies)
}

// ClientIP resolves the real client address of r. CF-Connecting-IP is
// trusted only from a Cloudflare peer, and X-Forwarded-For/X-Real-IP only
// from a peer inside trusted. Every forwarded value must parse as an IP;
// anything else falls back to the socket peer. Shared with the admin UI's
// login throttling so both resolve the same address.
func ClientIP(r *http.Request, trusted []*net.IPNet) string {
	remoteIP := socketPeerIP(r.RemoteAddr)
	if isCloudflareIP(remoteIP) {
		if ip := validIP(r.Header.Get("CF-Connecting-IP")); ip != "" {
			return ip
		}
	}
	if inNets(remoteIP, trusted) {
		if ip := forwardedFor(r.Header, trusted); ip != "" {
			return ip
		}
		if ip := validIP(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
	}
	return normalizeIP(remoteIP)
}

// forwardClientIP replaces the client-supplied forwarding headers on r with
// the address ClientIP resolved, so a backend that trusts them sees the real
// client instead of whatever the client sent. When clientIP came from a
// trusted proxy's header, X-Forwarded-For carries it and the ReverseProxy
// appends the peer; otherwise the ReverseProxy sets it to the peer alone.
func forwardClientIP(r *http.Request, clientIP string) {
	peer := normalizeIP(socketPeerIP(r.RemoteAddr))
	r.Header.Del("X-Forwarded-For")
	if clientIP != peer {
		r.Header.Set("X-Forwarded-For", clientIP)
	}
	r.Header.Set("X-Real-IP", clientIP)
	// Backends that build absolute URLs (OIDC issuers like Authelia, OAuth
	// redirects) need to know the client used HTTPS. Without TLS here, a
	// TLS-terminating proxy in front (Cloudflare) already sent the header.
	if r.TLS != nil {
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	r.Header.Del("CF-Connecting-IP")
	if isCloudflareIP(peer) {
		r.Header.Set("CF-Connecting-IP", clientIP)
	}
}

// forwardedFor returns the client X-Forwarded-For names (issue #154). Each
// proxy appends the address it received from, so only the right end of the
// chain was written by trusted proxies; everything left of the first
// untrusted address is whatever the client sent. Walking from the right and
// stopping there means a client can't choose its own address by sending
// the header itself. A chain of only trusted hops yields its leftmost.
func forwardedFor(h http.Header, trusted []*net.IPNet) string {
	hops := strings.Split(strings.Join(h.Values("X-Forwarded-For"), ","), ",")
	last := ""
	for i := len(hops) - 1; i >= 0; i-- {
		ip := validIP(hops[i])
		if ip == "" {
			break
		}
		last = ip
		if !inNets(ip, trusted) {
			break
		}
	}
	return last
}

// validIP returns s trimmed and normalized when it is an IP address, else "".
func validIP(s string) string {
	s = strings.TrimSpace(s)
	if net.ParseIP(s) == nil {
		return ""
	}
	return normalizeIP(s)
}

func inNets(ip string, nets []*net.IPNet) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

func socketPeerIP(remoteAddr string) string {
	ip, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		ip = remoteAddr
	}
	// A link-local peer arrives as "fe80::1%eth0". The zone names our own
	// interface, not the client, and no rule, trusted range or /64 key
	// parses with it (issue #304).
	if i := strings.IndexByte(ip, '%'); i >= 0 {
		ip = ip[:i]
	}
	return ip
}

// normalizeIP converts IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) to
// their plain IPv4 form so blocklist rules for "127.0.0.1" match regardless of
// whether the OS presents the connection as IPv4 or IPv6. Pure IPv6 addresses
// like ::1 are left as-is.
func normalizeIP(s string) string {
	ip := net.ParseIP(s)
	if ip == nil {
		return s
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// ── responseWriter ────────────────────────────────────────────────────────────

type responseWriter struct {
	http.ResponseWriter
	status int
	wrap   func(net.Conn) net.Conn // set for an inspected WebSocket (issue #403)
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

// Hijack and Flush passthrough are required because wrapping
// http.ResponseWriter in a struct hides any capabilities not part of the
// http.ResponseWriter interface itself (Go doesn't promote them just because
// the underlying concrete value supports them). Without Hijack,
// httputil.ReverseProxy can't upgrade a connection to a WebSocket — which
// breaks any backend that uses one, e.g. a Vite dev server's HMR client.
func (rw *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := rw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("underlying ResponseWriter does not support hijacking")
	}
	conn, brw, err := hj.Hijack()
	if err == nil && rw.wrap != nil {
		conn = rw.wrap(conn)
	}
	return conn, brw, err
}

// inspectWebSocket returns the wrapper for the client side of an upgrade to
// a service with WebSocket inspection (issue #403). Extensions are taken out
// of the handshake so no permessage-deflate is negotiated: frames stay
// readable without inflating. A violation is logged with the connection's
// request id, blocked in enforce mode (and the connection closed).
func (h *Handler) inspectWebSocket(r, out *http.Request, path string, app *storage.Service, engine *waf.Engine, appName, clientIP, country string, start time.Time, m reqMeta) func(net.Conn) net.Conn {
	out.Header.Del("Sec-WebSocket-Extensions")
	cfg := app.WebSocket
	enforce := cfg.Mode == "enforce"
	lim := wsinspect.Limits{MaxMessage: cfg.MaxMessageKiB << 10, PerSecond: cfg.PerSecond}
	var rule atomic.Int64
	if cfg.CRS && engine != nil {
		lim.Check = func(msg []byte) string {
			if id := engine.CheckMessage(r, clientIP, msg); id != 0 {
				rule.Store(int64(id))
				return "waf"
			}
			return ""
		}
	}
	// The log row keeps the path the client asked for, not the stripped one.
	lr := *r
	u := *r.URL
	u.Path, u.RawPath = path, ""
	lr.URL = &u
	report := func(v wsinspect.Violation) {
		action := wsinspect.Action(v, enforce)
		if enforce {
			metrics.WAFBlockedTotal.WithLabelValues(appName, "ws_violation").Inc()
			h.logBlocked(&lr, appName, clientIP, country, http.StatusSwitchingProtocols, int(rule.Load()), action, time.Since(start), m)
			return
		}
		h.logChallenged(&lr, appName, clientIP, http.StatusSwitchingProtocols, action, time.Since(start), m)
	}
	return func(c net.Conn) net.Conn { return wsinspect.Wrap(c, lim, enforce, report) }
}

func (rw *responseWriter) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// canonicalRedirect returns the URL to redirect r to when app has a
// canonical host and r arrived on one of its other names, else "".
// Prefix-matched services are left alone: they match on any host.
func canonicalRedirect(r *http.Request, app *storage.Service) string {
	if app.CanonicalHost == "" || app.Prefix != "" {
		return ""
	}
	host, port := r.Host, ""
	if h, p, err := net.SplitHostPort(r.Host); err == nil {
		host, port = h, p
	}
	if strings.EqualFold(host, app.CanonicalHost) {
		return ""
	}
	target := app.CanonicalHost
	if port != "" {
		target = net.JoinHostPort(target, port)
	}
	scheme := "http"
	// X-Forwarded-Proto covers a TLS-terminating proxy (e.g. Cloudflare
	// Flexible) in front; spoofing it only misdirects the spoofer's own request.
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + target + r.URL.RequestURI()
}

// responseStatus is the status echo recorded for c's response (0 when its
// writer isn't echo's *Response).
func responseStatus(c *echo.Context) int {
	if r, err := echo.UnwrapResponse(c.Response()); err == nil {
		return r.Status
	}
	return 0
}

// sequenceClient is who a sequence rule follows: the verified JWT subject,
// else the bot pass cookie's visitor id, else ratelimit.ClientKey.
func sequenceClient(sub, visitorID, ipKey string) string {
	switch {
	case sub != "":
		return "jwt:" + sub
	case visitorID != "":
		return "fp:" + visitorID
	}
	return "ip:" + ipKey
}

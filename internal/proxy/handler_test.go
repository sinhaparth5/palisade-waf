package proxy_test

import (
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // HIBP range API is SHA-1
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"palisade/internal/config"
	"palisade/internal/ext"
	"palisade/internal/proxy"
	"palisade/internal/security/adaptive"
	"palisade/internal/security/blocklist"
	"palisade/internal/security/bot"
	"palisade/internal/security/breach"
	"palisade/internal/security/challenge"
	"palisade/internal/security/geo"
	"palisade/internal/security/ratelimit"
	"palisade/internal/security/threatscore"
	"palisade/internal/security/waf"
	"palisade/internal/services"
	"palisade/internal/storage"

	"github.com/labstack/echo/v5"
)

// newTestHandler builds a fully wired Handler backed by a temp SQLite DB and
// a real Coraza/CRS WAF engine. backend is used as the single proxied service.
func newTestHandler(t testing.TB, backend *httptest.Server) *proxy.Handler {
	t.Helper()
	h, _, _ := newTestHandlerDB(t, backend)
	return h
}

// newTestHandlerDB is newTestHandler that also hands back the DB and registry.
func newTestHandlerDB(t testing.TB, backend *httptest.Server) (*proxy.Handler, *storage.DB, *services.Registry) {
	t.Helper()

	dir := t.TempDir()
	db, err := storage.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	if err := db.AddService("test-svc", "", "/", backend.URL, 0, 0); err != nil {
		t.Fatalf("add service: %v", err)
	}

	reg, err := services.New(db)
	if err != nil {
		t.Fatalf("registry: %v", err)
	}

	engine, err := waf.New(config.WAFConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatalf("waf init: %v", err)
	}

	ipbl, err := blocklist.NewIPBlocklist(db)
	if err != nil {
		t.Fatalf("ipbl: %v", err)
	}

	// Geo blocker with no DB path — uses bundled mmdb, blocks nothing by default.
	geoBl, err := geo.New("", db)
	if err != nil {
		t.Fatalf("geo: %v", err)
	}
	t.Cleanup(func() { geoBl.Close() })

	// Write a minimal GeoLite2 DB so the geo lookup doesn't fail on the
	// embedded copy path — it already embeds one, so no setup needed.
	_ = os.MkdirAll(filepath.Join(dir, "geo"), 0700)

	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	t.Cleanup(func() { rl.Stop() })

	return proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil), db, reg
}

func TestNormalRequestProxied(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	h := newTestHandler(t, backend)
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/hello", nil)
	req.Header.Set("X-Real-IP", "1.2.3.4")
	rec := httptest.NewRecorder()

	c := e.NewContext(req, rec)
	if err := h.Handle(c); err != nil {
		t.Fatalf("Handle returned error: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}
}

func TestSQLiBlockedByWAF(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // should never be reached
	}))
	defer backend.Close()

	h := newTestHandler(t, backend)
	e := echo.New()

	// Classic SQLi payload in the query string — CRS rules 942xxx cover this.
	req := httptest.NewRequest(http.MethodGet, "/?id=1'+OR+'1'='1", nil)
	req.Header.Set("X-Real-IP", "1.2.3.4")
	rec := httptest.NewRecorder()

	c := e.NewContext(req, rec)
	_ = h.Handle(c)

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 for SQLi payload, got %d", rec.Code)
	}
}

func TestXSSBlockedByWAF(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	h := newTestHandler(t, backend)
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, `/?q=<script>alert(1)</script>`, nil)
	req.Header.Set("X-Real-IP", "5.6.7.8")
	rec := httptest.NewRecorder()

	c := e.NewContext(req, rec)
	_ = h.Handle(c)

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 for XSS payload, got %d", rec.Code)
	}
}

// TestPerServiceWAFException confirms a rule exception scoped to one service
// (911100, "Method is not allowed by policy", which still refuses TRACE)
// only applies to that service's requests; a
// different service sharing the same WAF still gets blocked by the rule.
func TestPerServiceWAFException(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, err := storage.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	if err := db.AddService("open-svc", "", "/open", backend.URL, 0, 0); err != nil {
		t.Fatalf("add open-svc: %v", err)
	}
	if err := db.AddService("restricted-svc", "", "/restricted", backend.URL, 0, 0); err != nil {
		t.Fatalf("add restricted-svc: %v", err)
	}

	reg, err := services.New(db)
	if err != nil {
		t.Fatalf("registry: %v", err)
	}

	defaultEngine, err := waf.New(config.WAFConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatalf("default waf init: %v", err)
	}
	openEngine, err := waf.New(config.WAFConfig{Enabled: true}, []int{911100})
	if err != nil {
		t.Fatalf("open-svc waf init: %v", err)
	}
	wafByService := map[string]*waf.Engine{"open-svc": openEngine}

	ipbl, err := blocklist.NewIPBlocklist(db)
	if err != nil {
		t.Fatalf("ipbl: %v", err)
	}
	geoBl, err := geo.New("", db)
	if err != nil {
		t.Fatalf("geo: %v", err)
	}
	defer geoBl.Close()
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	h := proxy.NewHandler(reg, defaultEngine, wafByService, db, ipbl, geoBl, rl, nil, nil, nil, nil)
	e := echo.New()

	req := httptest.NewRequest(http.MethodTrace, "/open/posts/1", nil)
	req.Header.Set("X-Real-IP", "1.2.3.4")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	if err := h.Handle(c); err != nil {
		t.Fatalf("Handle returned error: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Errorf("open-svc TRACE: expected 200 (911100 disabled for this service), got %d", rec.Code)
	}

	req2 := httptest.NewRequest(http.MethodTrace, "/restricted/posts/1", nil)
	req2.Header.Set("X-Real-IP", "1.2.3.4")
	rec2 := httptest.NewRecorder()
	c2 := e.NewContext(req2, rec2)
	_ = h.Handle(c2)
	if rec2.Code != http.StatusForbidden {
		t.Errorf("restricted-svc TRACE: expected 403 (911100 still enforced globally), got %d", rec2.Code)
	}
}

func TestIPBlocklistBlocks(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	// Block 10.0.0.1 globally — build a fresh handler with a real IP rule.
	dir := t.TempDir()
	db, _ := storage.Open(filepath.Join(dir, "bl.db"))
	defer db.Close()
	_ = db.AddService("svc", "", "/", backend.URL, 0, 0)
	_ = db.AddIPRule("", "10.0.0.1", "block")

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	h2 := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil)
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	rec := httptest.NewRecorder()

	c := e.NewContext(req, rec)
	_ = h2.Handle(c)

	if rec.Code != http.StatusForbidden {
		t.Errorf("blocked IP should get 403, got %d", rec.Code)
	}
}

// TestRobotsTxtOpenToBannedIP checks that a plain GET of a crawler file skips
// the IP blocklist, while other paths and a /robots.txt with a query do not,
// and that the WAF still inspects it (issue #157).
func TestRobotsTxtOpenToBannedIP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, _ := storage.Open(filepath.Join(dir, "robots.db"))
	defer db.Close()
	_ = db.AddService("svc", "", "/", backend.URL, 0, 0)
	_ = db.AddIPRule("", "10.0.0.1", "block")

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, err := waf.New(config.WAFConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatalf("waf.New: %v", err)
	}
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()
	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil)
	e := echo.New()

	for _, tc := range []struct {
		method, target, referer string
		want                    int
	}{
		{http.MethodGet, "/robots.txt", "", http.StatusOK},
		{http.MethodHead, "/robots.txt", "", http.StatusOK},
		{http.MethodGet, "/sitemap.xml", "", http.StatusOK},
		{http.MethodGet, "/sitemap_index.xml", "", http.StatusOK},
		{http.MethodGet, "/llms.txt", "", http.StatusOK},
		{http.MethodGet, "/robots.txt", "<script>alert(1)</script>", http.StatusForbidden},
		{http.MethodGet, "/robots.txt?x=1", "", http.StatusForbidden},
		{http.MethodPost, "/robots.txt", "", http.StatusForbidden},
		{http.MethodGet, "/", "", http.StatusForbidden},
	} {
		req := httptest.NewRequest(tc.method, tc.target, nil)
		req.RemoteAddr = "10.0.0.1:12345"
		if tc.referer != "" {
			req.Header.Set("Referer", tc.referer)
		}
		rec := httptest.NewRecorder()
		_ = h.Handle(e.NewContext(req, rec))
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.target, rec.Code, tc.want)
		}
	}
}

// TestBannedIPBlockedDespiteActiveChallenge reproduces a reported bug: with
// bot protection enabled, a banned IP with no bypass cookie kept getting
// redirected to the JS challenge (307) instead of the expected 403 —
// because the challenge gate ran *before* the IP blocklist check, an
// already-banned client with no cookie never reached the check that would
// have blocked it. The IP blocklist must be checked before the challenge
// gate, regardless of whether bot protection is active.
func TestBannedIPBlockedDespiteActiveChallenge(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // should never be reached
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, err := storage.Open(filepath.Join(dir, "banned-challenge.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	if err := db.AddService("svc", "", "/", backend.URL, 0, 0); err != nil {
		t.Fatalf("add service: %v", err)
	}
	if err := db.AddIPRule("", "86.127.225.85", "block"); err != nil {
		t.Fatalf("add ip rule: %v", err)
	}

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	// Threshold 0 = every non-trusted client without a bypass cookie gets
	// challenged — matching the reported scenario (bot protection enabled).
	ch := challenge.New("test-secret", 3600, 0)

	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, ch, nil, nil)
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "86.127.225.85:12345"
	rec := httptest.NewRecorder()
	if err := h.Handle(e.NewContext(req, rec)); err != nil {
		t.Fatalf("Handle returned error: %v", err)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("banned IP with active challenge = %d, want 403 (must never reach the challenge redirect)", rec.Code)
	}
	if reason := rec.Header().Get("X-WAF-Block-Reason"); reason != "ip_blocked" {
		t.Errorf("X-WAF-Block-Reason = %q, want %q", reason, "ip_blocked")
	}
}

// TestGeoBlockedCountryBlockedDespiteActiveChallenge covers the same
// ordering fix for the geo blocklist: a blocked country must get 403, not a
// free pass through the challenge gate first.
func TestGeoBlockedCountryBlockedDespiteActiveChallenge(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // should never be reached
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, err := storage.Open(filepath.Join(dir, "geo-banned-challenge.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	if err := db.AddService("svc", "", "/", backend.URL, 0, 0); err != nil {
		t.Fatalf("add service: %v", err)
	}
	// 8.8.8.8 resolves to US in the bundled GeoLite2 DB (see geo package tests).
	if err := db.AddGeoRule("", "US", "block"); err != nil {
		t.Fatalf("add geo rule: %v", err)
	}

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, err := geo.New("", db)
	if err != nil {
		t.Fatalf("geo: %v", err)
	}
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	ch := challenge.New("test-secret", 3600, 0)

	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, ch, nil, nil)
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:12345"
	rec := httptest.NewRecorder()
	if err := h.Handle(e.NewContext(req, rec)); err != nil {
		t.Fatalf("Handle returned error: %v", err)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("geo-blocked country with active challenge = %d, want 403 (must never reach the challenge redirect)", rec.Code)
	}
	if reason := rec.Header().Get("X-WAF-Block-Reason"); reason != "geo_blocked" {
		t.Errorf("X-WAF-Block-Reason = %q, want %q", reason, "geo_blocked")
	}
}

func TestRateLimitReturns429(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, _ := storage.Open(filepath.Join(dir, "rl.db"))
	defer db.Close()
	_ = db.AddService("svc", "", "/", backend.URL, 0, 0)

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)

	// 1 req/s, burst 1 — second request from same IP must be throttled.
	rl := ratelimit.New(config.RateLimitConfig{Enabled: true, RequestsPerSecond: 1, Burst: 1})
	defer rl.Stop()

	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil)
	e := echo.New()

	sendReq := func() int {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Real-IP", "9.9.9.9")
		rec := httptest.NewRecorder()
		_ = h.Handle(e.NewContext(req, rec))
		return rec.Code
	}

	sendReq() // consumes burst
	if code := sendReq(); code != http.StatusTooManyRequests {
		t.Errorf("expected 429 after burst exhausted, got %d", code)
	}
}

func TestCFConnectingIPUsedAsRealIP(t *testing.T) {
	var capturedRemote string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The proxy strips CF-Connecting-IP from the upstream request, but we
		// verify the block decision uses it by blocking 203.0.113.1 in the blocklist.
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, _ := storage.Open(filepath.Join(dir, "cf.db"))
	defer db.Close()
	_ = db.AddService("svc", "", "/", backend.URL, 0, 0)
	_ = db.AddIPRule("", "203.0.113.1", "block")

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	_ = capturedRemote
	h2 := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil)
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// RemoteAddr is a CDN edge IP; real client IP is in CF-Connecting-IP.
	req.RemoteAddr = "104.18.0.1:443"
	req.Header.Set("CF-Connecting-IP", "203.0.113.1")
	rec := httptest.NewRecorder()

	c := e.NewContext(req, rec)
	_ = h2.Handle(c)

	if rec.Code != http.StatusForbidden {
		t.Errorf("CF-Connecting-IP should be used as real IP for blocklist check, got %d", rec.Code)
	}
}

func TestCFConnectingIPSpoofIgnored(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, _ := storage.Open(filepath.Join(dir, "spoof.db"))
	defer db.Close()
	_ = db.AddService("svc", "", "/", backend.URL, 0, 0)
	// Block the IP the attacker tries to impersonate via the spoofed header.
	_ = db.AddIPRule("", "203.0.113.1", "block")

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	h2 := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil)
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// RemoteAddr is NOT a Cloudflare IP — direct-to-origin connection.
	req.RemoteAddr = "198.51.100.5:12345"
	// Attacker sets CF-Connecting-IP trying to appear as a blocked IP or hide their own.
	req.Header.Set("CF-Connecting-IP", "203.0.113.1")
	rec := httptest.NewRecorder()

	c := e.NewContext(req, rec)
	_ = h2.Handle(c)

	// The spoofed header must be ignored; real IP 198.51.100.5 is not blocked → 200.
	if rec.Code != http.StatusOK {
		t.Errorf("spoofed CF-Connecting-IP should be ignored, expected 200 got %d", rec.Code)
	}
}

func TestForwardedHeadersIgnoredFromUntrustedSource(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, _ := storage.Open(filepath.Join(dir, "xff-spoof.db"))
	defer db.Close()
	_ = db.AddService("svc", "", "/", backend.URL, 0, 0)
	_ = db.AddIPRule("", "203.0.113.10", "block")

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil)
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.5:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	req.Header.Set("X-Real-IP", "203.0.113.10")
	rec := httptest.NewRecorder()

	_ = h.Handle(e.NewContext(req, rec))

	if rec.Code != http.StatusOK {
		t.Errorf("untrusted forwarded headers should be ignored, expected 200 got %d", rec.Code)
	}
}

func TestForwardedHeadersUsedFromTrustedProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, _ := storage.Open(filepath.Join(dir, "xff-trusted.db"))
	defer db.Close()
	_ = db.AddService("svc", "", "/", backend.URL, 0, 0)
	_ = db.AddIPRule("", "203.0.113.10", "block")

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil, "198.51.100.0/24")
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.5:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.10, 198.51.100.5")
	rec := httptest.NewRecorder()

	_ = h.Handle(e.NewContext(req, rec))

	if rec.Code != http.StatusForbidden {
		t.Errorf("trusted X-Forwarded-For should be used for blocklist check, got %d", rec.Code)
	}
}

func TestBackendSeesResolvedClientIP(t *testing.T) {
	var got http.Header
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, _ := storage.Open(filepath.Join(dir, "fwd.db"))
	defer db.Close()
	_ = db.AddService("svc", "", "/", backend.URL, 0, 0)

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil, "198.51.100.0/24")
	e := echo.New()

	cases := []struct {
		name, remote              string
		headers                   map[string]string
		wantXFF, wantReal, wantCF string
	}{
		{"direct client spoofing every header", "192.0.2.7:1234",
			map[string]string{"X-Forwarded-For": "6.6.6.6", "X-Real-IP": "6.6.6.6", "CF-Connecting-IP": "6.6.6.6"},
			"192.0.2.7", "192.0.2.7", ""},
		{"trusted proxy", "198.51.100.5:1234",
			map[string]string{"X-Forwarded-For": "6.6.6.6, 203.0.113.10", "X-Real-IP": "6.6.6.6"},
			"203.0.113.10, 198.51.100.5", "203.0.113.10", ""},
		{"cloudflare peer", "104.18.0.1:443",
			map[string]string{"CF-Connecting-IP": "203.0.113.1", "X-Forwarded-For": "6.6.6.6"},
			"203.0.113.1, 104.18.0.1", "203.0.113.1", "203.0.113.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got = nil
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remote
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			_ = h.Handle(e.NewContext(req, httptest.NewRecorder()))
			if got == nil {
				t.Fatal("request never reached the backend")
			}
			if v := got.Get("X-Forwarded-For"); v != tc.wantXFF {
				t.Errorf("X-Forwarded-For = %q, want %q", v, tc.wantXFF)
			}
			if v := got.Get("X-Real-IP"); v != tc.wantReal {
				t.Errorf("X-Real-IP = %q, want %q", v, tc.wantReal)
			}
			if v := got.Get("CF-Connecting-IP"); v != tc.wantCF {
				t.Errorf("CF-Connecting-IP = %q, want %q", v, tc.wantCF)
			}
			if v := req.Header.Get("X-Forwarded-For"); v != tc.headers["X-Forwarded-For"] {
				t.Errorf("inbound X-Forwarded-For changed to %q; the request log must keep what the client sent", v)
			}
		})
	}
}

func TestRateLimitHeadersPresent(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, err := storage.Open(filepath.Join(dir, "hdrs.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	if err := db.AddService("svc", "", "/", backend.URL, 5, 10); err != nil {
		t.Fatalf("add service: %v", err)
	}

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, nil, nil)
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Real-IP", "7.7.7.7")
	rec := httptest.NewRecorder()
	_ = h.Handle(e.NewContext(req, rec))

	if rec.Header().Get("CZ-RateLimit-Limit") == "" {
		t.Error("CZ-RateLimit-Limit header missing on rate-limited service response")
	}
	if rec.Header().Get("CZ-RateLimit-Remaining") == "" {
		t.Error("CZ-RateLimit-Remaining header missing")
	}
}

// A /_cz/* request that reaches the catch-all (an unregistered method/path,
// e.g. HEAD /_cz/challenge — only GET is routed to the challenge page) must
// 404, never redirect back to the challenge: that 307 points at /_cz/challenge
// itself, looping the client forever.
func TestChallengeNamespaceNeverChallengedOrProxied(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // should never be reached
	}))
	defer backend.Close()

	h := newTestHandler(t, backend)
	// Threshold 0 = every non-trusted client is challenged, so without the
	// /_cz/ guard this request would 307.
	h.ReloadBotProtection(challenge.New("test-secret", 3600, 0))
	e := echo.New()

	req := httptest.NewRequest(http.MethodHead, "/_cz/challenge", nil)
	req.Header.Set("X-Real-IP", "198.23.130.204")
	rec := httptest.NewRecorder()
	if err := h.Handle(e.NewContext(req, rec)); err != nil {
		t.Fatalf("Handle returned error: %v", err)
	}
	if rec.Code != http.StatusNotFound {
		t.Errorf("HEAD /_cz/challenge: expected 404, got %d (Location: %q)", rec.Code, rec.Header().Get("Location"))
	}

	// Sanity check the challenger is actually live: a normal path still 307s.
	req = httptest.NewRequest(http.MethodGet, "/index.html", nil)
	req.Header.Set("X-Real-IP", "198.23.130.204")
	rec = httptest.NewRecorder()
	_ = h.Handle(e.NewContext(req, rec))
	if rec.Code != http.StatusTemporaryRedirect {
		t.Errorf("normal path with active challenger: expected 307, got %d", rec.Code)
	}
}

// TestManifestBypassesChallengeGate covers issue #57: Android fetches the web
// app manifest with credentials omitted, so it never carries the bypass cookie
// and would be challenge-redirected on every page load — each 307 logged as an
// unsolved bot_challenge that autoban eventually turns into an IP ban.
func TestManifestBypassesChallengeGate(t *testing.T) {
	var served []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = append(served, r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	h := newTestHandler(t, backend)
	// Threshold 0 = every non-trusted client is challenged, so anything not
	// explicitly exempt 307s here.
	h.ReloadBotProtection(challenge.New("test-secret", 3600, 0))
	e := echo.New()

	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Real-IP", "198.23.130.204")
		rec := httptest.NewRecorder()
		if err := h.Handle(e.NewContext(req, rec)); err != nil {
			t.Fatalf("Handle(%s) returned error: %v", path, err)
		}
		return rec
	}

	for _, path := range []string{"/site.webmanifest", "/manifest.json"} {
		if rec := get(path); rec.Code != http.StatusOK {
			t.Errorf("%s: expected 200 (proxied), got %d (Location: %q)", path, rec.Code, rec.Header().Get("Location"))
		}
	}
	if len(served) != 2 {
		t.Errorf("backend saw %d manifest requests (%v), want 2", len(served), served)
	}

	// Sanity check the challenger is actually live: a normal path still 307s.
	if rec := get("/index.html"); rec.Code != http.StatusTemporaryRedirect {
		t.Errorf("normal path with active challenger: expected 307, got %d", rec.Code)
	}
}

// TestAdaptiveEnforcementTightensRateLimitForHighRiskIP exercises issue #16
// end to end: a client whose cached threat score is at/above the configured
// high-risk threshold gets a scaled-down effective rate limit, while an
// unscored client keeps the normal limit.
func TestAdaptiveEnforcementTightensRateLimitForHighRiskIP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, err := storage.Open(filepath.Join(dir, "adaptive-rl.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	if err := db.AddService("svc", "", "/", backend.URL, 0, 0); err != nil {
		t.Fatalf("add service: %v", err)
	}

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)

	// Generous global limit (burst 10) so an unscored IP sails through a
	// handful of requests; the point is the high-risk IP getting a much
	// smaller *effective* burst via adaptive scaling.
	rl := ratelimit.New(config.RateLimitConfig{Enabled: true, RequestsPerSecond: 100, Burst: 10})
	defer rl.Stop()

	scorer := threatscore.New(db, func(string) int { return 100 }, nil) // autoban part clamps to 40
	defer scorer.Stop()
	// Seed the cache directly (Record normally runs async off the log
	// worker) so CurrentScore reflects a high score before any request.
	scorer.Record(storage.RequestLog{RealIP: "203.0.113.50", BotScore: 100}) // 40 + 20 = 60

	if err := db.SetAdaptiveEnforcementConfig(storage.AdaptiveEnforcementConfig{
		Enabled: true, HighRiskThreshold: 50, LowRiskThreshold: 0,
		HighRiskRateScale: 0.2, LowRiskRateScale: 1.0, ForceChallengeThreshold: 100,
	}); err != nil {
		t.Fatal(err)
	}
	adaptivePolicy := adaptive.New(db)

	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, scorer, adaptivePolicy)
	e := echo.New()

	sendReq := func(ip string) int {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		// X-Real-IP is only honored from a trusted proxy (none configured
		// here) — set RemoteAddr directly, matching TestIPBlockedByRule.
		req.RemoteAddr = ip + ":12345"
		rec := httptest.NewRecorder()
		_ = h.Handle(e.NewContext(req, rec))
		return rec.Code
	}

	// High-risk IP: effective burst floor(10*0.2)=2. 3rd request must block.
	if code := sendReq("203.0.113.50"); code != http.StatusOK {
		t.Fatalf("high-risk IP request 1 = %d, want 200", code)
	}
	if code := sendReq("203.0.113.50"); code != http.StatusOK {
		t.Fatalf("high-risk IP request 2 = %d, want 200", code)
	}
	if code := sendReq("203.0.113.50"); code != http.StatusTooManyRequests {
		t.Fatalf("high-risk IP request 3 = %d, want 429 (scaled burst 2 exhausted)", code)
	}

	// Unscored IP: normal burst of 10 comfortably covers 3 requests.
	for i := 1; i <= 3; i++ {
		if code := sendReq("203.0.113.51"); code != http.StatusOK {
			t.Fatalf("unscored IP request %d = %d, want 200 (normal burst 10)", i, code)
		}
	}
}

// TestAdaptiveEnforcementForcesChallengeForHighRiskIP checks a client whose
// score meets ForceChallengeThreshold is redirected to the challenge page
// even though the per-service bot_mode is "inherit" and the request's own
// bot-analysis score never crosses the challenger's own threshold.
func TestAdaptiveEnforcementForcesChallengeForHighRiskIP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	dir := t.TempDir()
	db, err := storage.Open(filepath.Join(dir, "adaptive-challenge.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	if err := db.AddService("svc", "", "/", backend.URL, 0, 0); err != nil {
		t.Fatalf("add service: %v", err)
	}

	ipbl, _ := blocklist.NewIPBlocklist(db)
	geoBl, _ := geo.New("", db)
	defer geoBl.Close()
	reg, _ := services.New(db)
	engine, _ := waf.New(config.WAFConfig{Enabled: false}, nil)
	rl := ratelimit.New(config.RateLimitConfig{Enabled: false})
	defer rl.Stop()

	scorer := threatscore.New(db, func(string) int { return 100 }, nil)
	defer scorer.Stop()
	scorer.Record(storage.RequestLog{RealIP: "203.0.113.60", BotScore: 100}) // 40 + 20 = 60
	scorer.Record(storage.RequestLog{RealIP: "203.0.113.61", BotScore: 0})   // 0 — normal

	if err := db.SetAdaptiveEnforcementConfig(storage.AdaptiveEnforcementConfig{
		Enabled: true, HighRiskThreshold: 50, LowRiskThreshold: 0,
		HighRiskRateScale: 1.0, LowRiskRateScale: 1.0, ForceChallengeThreshold: 50,
	}); err != nil {
		t.Fatal(err)
	}
	adaptivePolicy := adaptive.New(db)

	h := proxy.NewHandler(reg, engine, nil, db, ipbl, geoBl, rl, nil, nil, scorer, adaptivePolicy)
	// Threshold 1000: botAnalysis's own score can never trigger a challenge
	// on its own — only the adaptive policy can, isolating what this test
	// actually proves.
	h.ReloadBotProtection(challenge.New("test-secret", 3600, 1000))
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// X-Real-IP is only honored from a trusted proxy (none configured here).
	req.RemoteAddr = "203.0.113.60:12345"
	rec := httptest.NewRecorder()
	_ = h.Handle(e.NewContext(req, rec))
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("high-risk IP: expected 307 challenge redirect, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.61:12345"
	rec = httptest.NewRecorder()
	_ = h.Handle(e.NewContext(req, rec))
	if rec.Code != http.StatusOK {
		t.Fatalf("normal-risk IP: expected 200 (proxied, no challenge), got %d", rec.Code)
	}
}

func TestHoneypotOnlyFiresOnBackend404(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-login.php" {
			return // a WordPress site really serves it
		}
		http.NotFound(w, r)
	}))
	defer backend.Close()

	h, db, reg := newTestHandlerDB(t, backend)
	// Paths CRS lets through; /.env and /.git/ are already CRS 930130 blocks.
	reg.SetHoneypots([]string{"/xmlrpc.php", "/wp-login.php", "/phpmyadmin/"})
	actions := make(chan string, 10)
	db.SetAutobanFn(func(e storage.RequestLog) { actions <- e.Action })

	for path, want := range map[string]bool{
		"/xmlrpc.php":             true,
		"/phpMyAdmin/index.php":   true,
		"//phpmyadmin//setup.php": true,  // no "../": CRS blocks traversal itself
		"/wp-login.php":           false, // served, so never a honeypot hit
		"/missing":                false, // a 404, but not on the list
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Real-IP", "1.2.3.4")
		if err := h.Handle(echo.New().NewContext(req, httptest.NewRecorder())); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-actions:
			if (got == "honeypot") != want {
				t.Errorf("%s logged with action %q, want honeypot=%v", path, got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: no log entry", path)
		}
	}
}

func TestTrustedIPSkipsPipeline(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer backend.Close()

	h, db, reg := newTestHandlerDB(t, backend)
	reg.SetHoneypots([]string{"/xmlrpc.php"})
	trusted, err := services.ParseTrustedIPs([]string{"203.0.113.0/24", "2001:db8::1"})
	if err != nil {
		t.Fatal(err)
	}
	reg.SetTrustedIPs(trusted)
	actions := make(chan string, 10)
	db.SetAutobanFn(func(e storage.RequestLog) { actions <- e.Action })

	sqli := "/?id=1%27%20OR%20%271%27=%271"
	for _, tc := range []struct {
		ip, path   string
		wantCode   int
		wantAction string
	}{
		{"198.51.100.7", sqli, http.StatusForbidden, ""},
		{"203.0.113.9", sqli, http.StatusNotFound, ""},
		{"[2001:db8::1]", sqli, http.StatusNotFound, ""},
		{"198.51.100.7", "/xmlrpc.php", http.StatusNotFound, "honeypot"},
		{"203.0.113.9", "/xmlrpc.php", http.StatusNotFound, ""},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.RemoteAddr = tc.ip + ":1234"
		rec := httptest.NewRecorder()
		if err := h.Handle(echo.New().NewContext(req, rec)); err != nil {
			t.Fatal(err)
		}
		if rec.Code != tc.wantCode {
			t.Errorf("%s %s: status %d, want %d", tc.ip, tc.path, rec.Code, tc.wantCode)
		}
		select {
		case got := <-actions:
			if tc.wantAction != "" && got != tc.wantAction || tc.wantAction == "" && got == "honeypot" {
				t.Errorf("%s %s: action %q, want %q", tc.ip, tc.path, got, tc.wantAction)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s %s: no log entry", tc.ip, tc.path)
		}
	}
}

func TestLoginProtection(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	svc := reg.List()[0]
	if err := db.SetServiceBotMode(svc.ID, "off"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetServiceLoginPaths(svc.ID, []string{"/login"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	e := echo.New()
	do := func(method, path, ip string) int {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = ip + ":1234"
		rec := httptest.NewRecorder()
		_ = h.Handle(e.NewContext(req, rec))
		return rec.Code
	}

	// Submissions are limited per client, IPv6 per /64; page loads aren't.
	for i := 0; i < services.LoginBurst; i++ {
		if code := do(http.MethodPost, "/login", "2001:db8:1:2::"+strconv.Itoa(i+1)); code != http.StatusOK {
			t.Fatalf("submission %d: %d, want 200", i+1, code)
		}
	}
	if code := do(http.MethodPost, "/Login/", "2001:db8:1:2::99"); code != http.StatusTooManyRequests {
		t.Fatalf("over the burst: %d, want 429", code)
	}
	if code := do(http.MethodGet, "/login", "2001:db8:1:2::99"); code != http.StatusOK {
		t.Fatalf("page load: %d, want 200", code)
	}
	if code := do(http.MethodPost, "/login", "203.0.113.70"); code != http.StatusOK {
		t.Fatalf("another client: %d, want 200", code)
	}
	if code := do(http.MethodPost, "/other", "2001:db8:1:2::99"); code != http.StatusOK {
		t.Fatalf("non-login path: %d, want 200", code)
	}

	// The challenge is forced on login paths even with the service's bot
	// mode off, and only there.
	h.ReloadBotProtection(challenge.New("test-secret", 3600, 1000))
	if code := do(http.MethodGet, "/login", "203.0.113.71"); code != http.StatusTemporaryRedirect {
		t.Fatalf("login page without bypass cookie: %d, want 307", code)
	}
	if code := do(http.MethodGet, "/other", "203.0.113.71"); code != http.StatusOK {
		t.Fatalf("other page: %d, want 200", code)
	}
}

func TestAICrawlerPolicy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	svc := reg.List()[0]
	// Every client is challenged unless something lets it skip the gate.
	if err := db.SetServiceBotMode(svc.ID, "always"); err != nil {
		t.Fatal(err)
	}
	if err := bot.AddPinnedCrawlers("oai-searchbot=203.0.113.80"); err != nil {
		t.Fatal(err)
	}
	h.ReloadBotProtection(challenge.New("test-secret", 3600, 1000))
	e := echo.New()
	do := func(path, ua, ip string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = ip + ":1234"
		req.Header.Set("User-Agent", ua)
		rec := httptest.NewRecorder()
		_ = h.Handle(e.NewContext(req, rec))
		return rec.Code, rec.Header().Get("X-WAF-Block-Reason")
	}
	set := func(global, service string) {
		t.Helper()
		if err := db.SetAICrawlerPolicy(global); err != nil {
			t.Fatal(err)
		}
		if err := db.SetServiceAICrawlerPolicy(svc.ID, service); err != nil {
			t.Fatal(err)
		}
		if err := reg.Reload(db); err != nil {
			t.Fatal(err)
		}
	}
	const (
		search   = "Mozilla/5.0; compatible; OAI-SearchBot/1.0"
		training = "Mozilla/5.0; compatible; GPTBot/1.2"
		user     = "Mozilla/5.0; compatible; ChatGPT-User/1.0"
	)

	tests := []struct {
		name, global, service, path, ua, ip string
		want                                int
		wantReason                          string
	}{
		{"no policy: challenged like anyone", "", "", "/", search, "203.0.113.80", http.StatusTemporaryRedirect, ""},
		{"global block", "training=block", "", "/", training, "198.51.100.1", http.StatusForbidden, "ai_crawler_blocked"},
		{"blocked crawler still reads robots.txt", "training=block", "", "/robots.txt", training, "198.51.100.1", http.StatusOK, ""},
		{"blocked crawler still reads llms.txt", "training=block", "", "/llms.txt", training, "198.51.100.1", http.StatusOK, ""},
		{"other category unaffected", "training=block", "", "/", user, "198.51.100.1", http.StatusTemporaryRedirect, ""},
		{"verified allow skips challenge", "search=allow", "", "/", search, "203.0.113.80", http.StatusOK, ""},
		{"spoofed allow is challenged", "search=allow", "", "/", search, "198.51.100.1", http.StatusTemporaryRedirect, ""},
		{"service overrides global", "search=allow", "search=block", "/", search, "203.0.113.80", http.StatusForbidden, "ai_crawler_blocked"},
		{"service inherits other categories", "training=block", "search=allow", "/", training, "198.51.100.1", http.StatusForbidden, "ai_crawler_blocked"},
		{"challenge category", "user=challenge", "", "/", user, "198.51.100.1", http.StatusTemporaryRedirect, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set(tt.global, tt.service)
			code, reason := do(tt.path, tt.ua, tt.ip)
			if code != tt.want || reason != tt.wantReason {
				t.Fatalf("got %d %q, want %d %q", code, reason, tt.want, tt.wantReason)
			}
		})
	}

	// Trusted IPs skip the policy like every other stage.
	set("training=block", "")
	if err := db.SetTrustedIPs([]string{"198.51.100.9"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	if code, _ := do("/", training, "198.51.100.9"); code != http.StatusOK {
		t.Fatalf("trusted IP: %d, want 200", code)
	}
}

func TestLeakedPasswordCheck(t *testing.T) {
	var gotHeader atomic.Value
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader.Store(r.Header.Get("X-Palisade-Leaked-Password"))
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Body", string(body))
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	const leakedPW = "password123"
	var hibpDown atomic.Bool
	hibp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hibpDown.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		sum := sha1.Sum([]byte(leakedPW)) //nolint:gosec // HIBP range API is SHA-1
		h := strings.ToUpper(hex.EncodeToString(sum[:]))
		if strings.HasSuffix(r.URL.Path, h[:5]) {
			fmt.Fprintf(w, "%s:9\r\n", h[5:])
		}
	}))
	defer hibp.Close()

	h, db, reg := newTestHandlerDB(t, backend)
	h.SetBreachChecker(breach.New(hibp.URL + "/"))
	logs := make(chan storage.RequestLog, 100)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	svc := reg.List()[0]
	if err := db.SetServiceBotMode(svc.ID, "off"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetServiceLoginPaths(svc.ID, []string{"/login"}); err != nil {
		t.Fatal(err)
	}
	e := echo.New()
	ip := 0
	do := func(path, password, spoof string) *httptest.ResponseRecorder {
		ip++
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("user=a&password="+password))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113." + strconv.Itoa(ip) + ":1234"
		if spoof != "" {
			req.Header.Set("X-Palisade-Leaked-Password", spoof)
		}
		rec := httptest.NewRecorder()
		_ = h.Handle(e.NewContext(req, rec))
		return rec
	}
	set := func(action string) {
		t.Helper()
		if err := db.SetServiceBreachCheck(svc.ID, action, nil); err != nil {
			t.Fatal(err)
		}
		if err := reg.Reload(db); err != nil {
			t.Fatal(err)
		}
	}
	nextLog := func() storage.RequestLog {
		t.Helper()
		select {
		case l := <-logs:
			return l
		case <-time.After(2 * time.Second):
			t.Fatal("no request logged")
			return storage.RequestLog{}
		}
	}

	tests := []struct {
		name, action, path, password, spoof string
		want                                int
		wantAction, wantHeader              string
	}{
		{"off by default", "", "/login", leakedPW, "", http.StatusOK, "", ""},
		{"log: leaked forwarded with header", "log", "/login", leakedPW, "", http.StatusOK, "leaked_password:log", "1"},
		{"log: clean password", "log", "/login", "f7Kq-unique-2c9", "", http.StatusOK, "", ""},
		{"log: client header stripped", "log", "/login", "f7Kq-unique-2c9", "1", http.StatusOK, "", ""},
		{"not a login path", "block", "/other", leakedPW, "", http.StatusOK, "", ""},
		{"block", "block", "/login", leakedPW, "", http.StatusForbidden, "leaked_password:block", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set(tt.action)
			gotHeader.Store("")
			rec := do(tt.path, tt.password, tt.spoof)
			if rec.Code != tt.want {
				t.Fatalf("status %d, want %d", rec.Code, tt.want)
			}
			if tt.want == http.StatusOK {
				if got := gotHeader.Load(); got != tt.wantHeader {
					t.Errorf("backend header %q, want %q", got, tt.wantHeader)
				}
				if rec.Header().Get("X-Body") != "user=a&password="+tt.password {
					t.Errorf("backend body %q: must be forwarded intact", rec.Header().Get("X-Body"))
				}
			}
			l := nextLog()
			if l.Action != tt.wantAction {
				t.Errorf("logged action %q, want %q", l.Action, tt.wantAction)
			}
			if dump := fmt.Sprintf("%+v", l); strings.Contains(dump, tt.password) {
				t.Errorf("password reached the request log: %s", dump)
			}
		})
	}

	// HIBP down: the login goes through unchecked.
	set("block")
	hibpDown.Store(true)
	h.SetBreachChecker(breach.New(hibp.URL + "/"))
	if rec := do("/login", leakedPW, ""); rec.Code != http.StatusOK {
		t.Fatalf("HIBP down: %d, want 200 (fail open)", rec.Code)
	}
}

// TestClientCertMTLS: a required-mTLS host is enforced even when a Prefix "/"
// service is what routes it, logs mtls_required with the fingerprint, and
// forwards only Palisade's own X-Client-Cert-* headers.
func TestClientCertMTLS(t *testing.T) {
	var got atomic.Value
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Clone())
	}))
	defer backend.Close()
	t.Chdir(t.TempDir())
	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 10)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "svc-a"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)},
		caCert, &leafKey.PublicKey, caKey)
	leaf, _ := x509.ParseCertificate(leafDER)

	if err := db.AddService("secure", "secure.test", "", backend.URL, 0, 0); err != nil {
		t.Fatal(err)
	}
	caPath, err := services.SaveClientCA(1, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	if err != nil {
		t.Fatal(err)
	}
	list, _ := db.ListServices()
	for _, s := range list {
		_ = db.SetServiceBotMode(s.ID, "off")
		if s.Name == "secure" {
			if err := db.SetServiceMTLS(s.ID, storage.ServiceMTLS{Mode: "required", CAPath: caPath}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}

	do := func(cert *x509.Certificate) (*httptest.ResponseRecorder, storage.RequestLog) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://secure.test/x", nil)
		req.Header.Set("X-Client-Cert-Verified", "1")
		req.Header.Set("X-Client-Cert-Subject", "CN=admin")
		req.TLS = &tls.ConnectionState{}
		if cert != nil {
			req.TLS.PeerCertificates = []*x509.Certificate{cert}
		}
		rec := httptest.NewRecorder()
		_ = h.Handle(echo.New().NewContext(req, rec))
		select {
		case l := <-logs:
			return rec, l
		case <-time.After(2 * time.Second):
			t.Fatal("no request logged")
		}
		return rec, storage.RequestLog{}
	}

	got.Store(http.Header{})
	rec, l := do(nil)
	if rec.Code != http.StatusForbidden || l.Action != "mtls_required" || !l.Blocked {
		t.Fatalf("no cert: %d %q, want 403 mtls_required", rec.Code, l.Action)
	}
	if len(got.Load().(http.Header)) != 0 {
		t.Fatal("backend reached without a cert")
	}

	rec, l = do(leaf)
	hdr := got.Load().(http.Header)
	if rec.Code != http.StatusOK || hdr.Get("X-Client-Cert-Verified") != "1" || hdr.Get("X-Client-Cert-Subject") != "CN=svc-a" {
		t.Fatalf("valid cert: %d, backend saw verified=%q subject=%q", rec.Code, hdr.Get("X-Client-Cert-Verified"), hdr.Get("X-Client-Cert-Subject"))
	}
	fp := hdr.Get("X-Client-Cert-Fingerprint")
	if len(fp) != 64 || !strings.Contains(l.HeadersJSON, fp) {
		t.Fatalf("fingerprint %q not forwarded and logged: %s", fp, l.HeadersJSON)
	}
}

// TestResponseInspection: a backend SQL error page is logged or replaced by
// a 502 per the service's mode, the backend is asked for an uncompressed
// body, and Palisade's own compression still answers the client.
func TestResponseInspection(t *testing.T) {
	const sqlError = "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</body></html>"
	clean := "<html><body>" + strings.Repeat("<p>hello</p>", 200) + "</body></html>"
	// Gzips whenever asked, like most real backends.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var out io.Writer = w
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			defer zw.Close()
			out = zw
		}
		page := sqlError
		if r.URL.Path == "/clean" {
			page = clean
		} else {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_, _ = io.WriteString(out, page)
	}))
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 10)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	svc := reg.List()[0]
	_ = db.SetServiceBotMode(svc.ID, "off")
	_ = db.SetServiceCompress(svc.ID, true)

	do := func(mode, path string) (*httptest.ResponseRecorder, storage.RequestLog) {
		t.Helper()
		if err := db.SetServiceResponseInspect(svc.ID, mode); err != nil {
			t.Fatal(err)
		}
		if err := reg.Reload(db); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		_ = h.Handle(echo.New().NewContext(req, rec))
		select {
		case l := <-logs:
			return rec, l
		case <-time.After(2 * time.Second):
			t.Fatal("no request logged")
		}
		return rec, storage.RequestLog{}
	}
	body := func(rec *httptest.ResponseRecorder) string {
		t.Helper()
		if rec.Header().Get("Content-Encoding") != "gzip" {
			return rec.Body.String()
		}
		zr, err := gzip.NewReader(rec.Body)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(zr)
		return string(b)
	}

	if rec, l := do("", "/err"); rec.Code != 500 || l.Action != "" || body(rec) != sqlError {
		t.Fatalf("off: %d %q", rec.Code, l.Action)
	}
	rec, l := do("log", "/err")
	if rec.Code != 500 || body(rec) != sqlError || l.Action != "response_leak:log" || l.RuleID < 951000 || l.RuleID >= 952000 || l.Blocked {
		t.Fatalf("log: %d %q rule %d blocked=%v", rec.Code, l.Action, l.RuleID, l.Blocked)
	}
	rec, l = do("block", "/err")
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "SQL") || l.Action != "response_leak:block" || !l.Blocked || l.RuleID == 0 {
		t.Fatalf("block: %d %q %q rule %d", rec.Code, rec.Body.String(), l.Action, l.RuleID)
	}
	// A clean page passes and is still compressed for the client; the
	// block above didn't take the backend out of rotation either.
	rec, l = do("block", "/clean")
	if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "gzip" || body(rec) != clean || l.Action != "" {
		t.Fatalf("clean: %d encoding=%q %q", rec.Code, rec.Header().Get("Content-Encoding"), l.Action)
	}
	if healthy, _ := reg.IsHealthy(svc.Name); !healthy {
		t.Error("blocked response marked the backend down")
	}
}

func TestResponseCheck(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Accept-Encoding", r.Header.Get("Accept-Encoding"))
		_, _ = io.WriteString(w, "secret")
	}))
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 10)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	_ = db.SetServiceBotMode(reg.List()[0].ID, "off")
	_ = reg.Reload(db)
	mode := ""
	ext.ResponseCheck = func(string) func(*http.Request, *http.Response) (string, bool) {
		if mode == "" {
			return nil
		}
		return func(_ *http.Request, resp *http.Response) (string, bool) {
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(strings.NewReader("******"))
			return "data_leak:" + mode, mode == "block"
		}
	}
	t.Cleanup(func() { ext.ResponseCheck = nil })
	do := func(m string) (*httptest.ResponseRecorder, storage.RequestLog) {
		t.Helper()
		mode = m
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		_ = h.Handle(echo.New().NewContext(req, rec))
		select {
		case l := <-logs:
			return rec, l
		case <-time.After(2 * time.Second):
			t.Fatal("no request logged")
		}
		return rec, storage.RequestLog{}
	}
	// No check: the request is untouched.
	if rec, l := do(""); rec.Body.String() != "secret" || rec.Header().Get("X-Accept-Encoding") != "gzip" || l.Action != "" {
		t.Fatalf("no check: %q %q %q", rec.Body.String(), rec.Header().Get("X-Accept-Encoding"), l.Action)
	}
	if rec, l := do("mask"); rec.Body.String() != "******" || l.Action != "data_leak:mask" || l.Blocked {
		t.Fatalf("mask: %q %q blocked=%v", rec.Body.String(), l.Action, l.Blocked)
	}
	if rec, l := do("block"); rec.Code != http.StatusBadGateway || rec.Header().Get("X-WAF-Block-Reason") != "data_leak" || l.Action != "data_leak:block" || !l.Blocked {
		t.Fatalf("block: %d %q %q blocked=%v", rec.Code, rec.Header().Get("X-WAF-Block-Reason"), l.Action, l.Blocked)
	}
}

// TestWAFBlockLogsMatchedRules: a CRS anomaly block is stored with the rules
// that added up to it (issue #395), not just 949110.
func TestWAFBlockLogsMatchedRules(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 10)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	_ = db.SetServiceBotMode(reg.List()[0].ID, "off")
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "*/*")
	rec := httptest.NewRecorder()
	_ = h.Handle(echo.New().NewContext(req, rec))
	var l storage.RequestLog
	select {
	case l = <-logs:
	case <-time.After(2 * time.Second):
		t.Fatal("no request logged")
	}
	if rec.Code != http.StatusForbidden || l.RuleID != 949110 {
		t.Fatalf("got %d, rule %d", rec.Code, l.RuleID)
	}
	d, err := db.GetRequestByID(l.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.MatchedRules, `"id":930130`) {
		t.Errorf("matched_rules = %q, want 930130", d.MatchedRules)
	}
}

func TestOnLogin(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if b, _ := io.ReadAll(r.Body); string(b) != "user=a&password=x" {
			t.Errorf("backend body %q", b)
		}
	}))
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	svc := reg.List()[0]
	if err := db.SetServiceBotMode(svc.ID, "off"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetServiceLoginPaths(svc.ID, []string{"/login"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	var seen string
	deceive := false
	ext.OnLogin = func(r *http.Request, body []byte, _, _ string) *ext.LoginVerdict {
		seen = string(body)
		if deceive {
			return &ext.LoginVerdict{Action: "ato:ip", Status: http.StatusUnauthorized, ContentType: "text/plain", Body: []byte("bad")}
		}
		return nil
	}
	t.Cleanup(func() { ext.OnLogin = nil })
	do := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("user=a&password=x"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.9:1234"
		rec := httptest.NewRecorder()
		_ = h.Handle(echo.New().NewContext(req, rec))
		return rec
	}
	if rec := do(); rec.Code != http.StatusOK || hits.Load() != 1 || seen != "user=a&password=x" {
		t.Fatalf("pass: %d hits=%d seen=%q", rec.Code, hits.Load(), seen)
	}
	deceive = true
	if rec := do(); rec.Code != http.StatusUnauthorized || rec.Body.String() != "bad" || hits.Load() != 1 || rec.Header().Get("X-WAF-Block-Reason") != "" {
		t.Fatalf("deceive: %d %q hits=%d", rec.Code, rec.Body, hits.Load())
	}
}

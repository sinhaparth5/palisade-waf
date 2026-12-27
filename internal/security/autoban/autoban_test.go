package autoban

import (
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"palisade/internal/storage"
)

// fakeStore satisfies the store interface without a database.
type fakeStore struct {
	mu    sync.Mutex
	cfg   storage.AutobanConfig
	rules map[string]string // "app:ip" → rule_type
	notes map[string]string // ip → note

	expiredBefore time.Time // last ExpireAutobans cutoff
	failAdds      int       // AddIPRuleWithNote fails this many times first
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		cfg:   storage.DefaultAutobanConfig(),
		rules: make(map[string]string),
		notes: make(map[string]string),
	}
}

func (f *fakeStore) GetAutobanConfig() (storage.AutobanConfig, error) { return f.cfg, nil }
func (f *fakeStore) GetIPRuleType(appName, ip string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rules[appName+":"+ip], nil
}
func (f *fakeStore) AddIPRuleWithNote(appName, ip, ruleType, note string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAdds > 0 {
		f.failAdds--
		return errors.New("db down")
	}
	f.rules[appName+":"+ip] = ruleType
	f.notes[ip] = note
	return nil
}

func (f *fakeStore) ExpireAutobans(cutoff time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expiredBefore = cutoff
	return 1, nil
}

func (f *fakeStore) banNote(ip string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.notes[ip]
}

// testBanner builds a Banner with a fixed clock, synchronous ban execution,
// and no janitor goroutine.
func testBanner(db *fakeStore, now time.Time) (*Banner, *[]string) {
	var notified []string
	reloads := 0
	b := &Banner{
		db:     db,
		reload: func() { reloads++ },
		notify: func(ip, reason string) { notified = append(notified, ip+" | "+reason) },
		hist:   make(map[string][]event),
		banned: make(map[string]time.Time),
		stop:   make(chan struct{}),
		now:    func() time.Time { return now },
		spawn:  func(fn func()) { fn() }, // synchronous in tests
	}
	b.ReloadConfig()
	return b, &notified
}

func blockedEvent(ip, action string, ruleID int, at time.Time) storage.RequestLog {
	return storage.RequestLog{Timestamp: at, RealIP: ip, Blocked: true, Action: action, RuleID: ruleID, Status: 403}
}

func TestSevereAttackBansQuickly(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	b, notified := testBanner(db, now)

	// Two SQLi-class hits (942100) = 10 points = default threshold.
	b.Record(blockedEvent("203.0.113.7", "deny", 942100, now))
	b.Record(blockedEvent("203.0.113.7", "deny", 942100, now.Add(time.Second)))

	if got := db.rules[":203.0.113.7"]; got != "block" {
		t.Fatalf("rule = %q, want block", got)
	}
	note := db.banNote("203.0.113.7")
	if !strings.HasPrefix(note, "Auto-banned — ") || !strings.Contains(note, "2 critical WAF hits") {
		t.Errorf("note = %q, want Auto-banned prefix and critical-hit breakdown", note)
	}
	if len(*notified) != 1 || !strings.Contains((*notified)[0], "203.0.113.7") {
		t.Errorf("notified = %v, want exactly one alert for the banned IP", *notified)
	}
}

func TestRepeatOffenderRateLimitedBans(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	b, notified := testBanner(db, now)

	for i := 0; i < 10; i++ {
		b.Record(blockedEvent("198.51.100.9", "rate_limited", 0, now.Add(time.Duration(i)*time.Second)))
	}
	if db.rules[":198.51.100.9"] != "block" {
		t.Fatal("10 rate-limited requests in the window should ban")
	}
	if len(*notified) != 1 {
		t.Fatalf("notified %d times, want 1", len(*notified))
	}

	// Further blocked events for the same IP must not re-ban or re-notify.
	b.Record(blockedEvent("198.51.100.9", "rate_limited", 0, now.Add(time.Minute)))
	if len(*notified) != 1 {
		t.Errorf("duplicate ban alert sent")
	}
}

// challengedEvent mirrors what proxy.logChallenged queues: a 307 redirect to
// the challenge page, explicitly NOT marked Blocked.
func challengedEvent(ip string, at time.Time) storage.RequestLog {
	return storage.RequestLog{Timestamp: at, RealIP: ip, Blocked: false, Action: "bot_challenge", Status: 307}
}

func TestChallengeLoopBans(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 3, 9, 16, 12, 0, time.UTC)
	b, notified := testBanner(db, now)

	// A scanner bounced to the challenge page over and over without ever
	// solving it — 10 redirects at 1 point each crosses the default threshold.
	for i := 0; i < 10; i++ {
		b.Record(challengedEvent("198.23.130.204", now.Add(time.Duration(i)*time.Second)))
	}
	if db.rules[":198.23.130.204"] != "block" {
		t.Fatal("10 unsolved challenge redirects in the window should ban")
	}
	note := db.banNote("198.23.130.204")
	if !strings.Contains(note, "10 unsolved bot challenges") {
		t.Errorf("note = %q, want unsolved-challenge breakdown", note)
	}
	if len(*notified) != 1 {
		t.Fatalf("notified %d times, want 1", len(*notified))
	}
}

// TestReturningChallengeNeverScores pins issue #345: challenges of a browser
// holding a pass cookie (a phone tab after an IP change) don't ban it, while
// the other challenge reasons still score.
func TestReturningChallengeNeverScores(t *testing.T) {
	now := time.Date(2026, 7, 3, 9, 16, 12, 0, time.UTC)
	for _, tt := range []struct {
		action string
		ban    bool
	}{
		{"bot_challenge:returning", false},
		{"bot_challenge:privacypass", false},
		{"bot_challenge:adaptive", true},
		{"bot_challenge:login", true},
	} {
		t.Run(tt.action, func(t *testing.T) {
			db := newFakeStore()
			b, _ := testBanner(db, now)
			for i := range 20 {
				e := challengedEvent("198.23.130.204", now.Add(time.Duration(i)*time.Second))
				e.Action = tt.action
				b.Record(e)
			}
			if got := db.rules[":198.23.130.204"] == "block"; got != tt.ban {
				t.Fatalf("banned = %v, want %v", got, tt.ban)
			}
		})
	}
}

func TestOtherUnblockedTrafficNeverScores(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 3, 9, 0, 0, 0, time.UTC)
	b, _ := testBanner(db, now)

	// Plain proxied traffic (Blocked=false, no action) must not accumulate.
	for i := 0; i < 50; i++ {
		b.Record(storage.RequestLog{Timestamp: now.Add(time.Duration(i) * time.Second), RealIP: "203.0.113.50", Status: 200})
	}
	if db.rules[":203.0.113.50"] != "" {
		t.Fatal("normal allowed traffic must never contribute to a ban")
	}
}

func TestEventsOutsideWindowDoNotCount(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	b, _ := testBanner(db, now)

	// 9 rate-limited events 11 minutes ago are outside the 10-minute window.
	old := now.Add(-11 * time.Minute)
	for i := 0; i < 9; i++ {
		b.hist["198.51.100.9"] = append(b.hist["198.51.100.9"], event{t: old, pts: ptsRateLimited, rl: true})
	}
	b.Record(blockedEvent("198.51.100.9", "rate_limited", 0, now))
	if db.rules[":198.51.100.9"] != "" {
		t.Fatal("stale events outside the window must not contribute to a ban")
	}
}

func TestNeverBansPrivateOrAlreadyHandledIPs(t *testing.T) {
	db := newFakeStore()
	db.rules[":203.0.113.50"] = "allow" // admin allow rule
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	b, notified := testBanner(db, now)

	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.5", "fe80::1", "", "not-an-ip"} {
		for i := 0; i < 5; i++ {
			b.Record(blockedEvent(ip, "deny", 942100, now))
		}
		if db.rules[":"+ip] == "block" {
			t.Errorf("banned unbannable address %q", ip)
		}
	}

	// Allow-listed IP: threshold crossing must not overwrite the admin rule.
	for i := 0; i < 5; i++ {
		b.Record(blockedEvent("203.0.113.50", "deny", 942100, now))
	}
	if db.rules[":203.0.113.50"] != "allow" {
		t.Error("auto-ban overwrote an admin allow rule")
	}
	if len(*notified) != 0 {
		t.Errorf("alerts sent for unbannable IPs: %v", *notified)
	}
}

func TestAlreadyBlockedTrafficNeverScores(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	b, notified := testBanner(db, now)

	for i := 0; i < 50; i++ {
		b.Record(blockedEvent("203.0.113.8", "ip_blocked_global", 0, now))
		b.Record(blockedEvent("203.0.113.8", "ip_blocked_intel", 0, now))
		b.Record(blockedEvent("203.0.113.8", "geo_blocked:CN", 0, now))
	}
	if len(b.hist["203.0.113.8"]) != 0 || len(*notified) != 0 {
		t.Fatal("already-blocked traffic must not score or alert")
	}
}

func TestDisabledConfigNeverBans(t *testing.T) {
	db := newFakeStore()
	db.cfg.Enabled = false
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	b, _ := testBanner(db, now)

	for i := 0; i < 20; i++ {
		b.Record(blockedEvent("203.0.113.9", "deny", 942100, now))
	}
	if len(db.rules) != 0 {
		t.Fatal("disabled autoban still created rules")
	}
}

// TestScoreReflectsRecentHistory checks the exported Score accessor added
// for the threatscore package: it reflects unexpired points, decays once
// events fall outside the window, and — the specific regression this test
// guards against — never mutates b.hist (Score must not reuse pruneEvents,
// which compacts its slice in place via evs[:0] and would corrupt the
// backing array if called read-only without reassigning the result).
func TestScoreReflectsRecentHistory(t *testing.T) {
	db := newFakeStore()
	db.cfg.WindowMinutes = 10
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	b, _ := testBanner(db, now)

	// One generic WAF hit (2 pts) well inside the window, one rate-limited
	// hit (1 pt) also inside — below the default threshold, so no ban.
	b.Record(blockedEvent("203.0.113.20", "deny", 920100, now))
	b.Record(blockedEvent("203.0.113.20", "rate_limited", 0, now))

	if got := b.Score("203.0.113.20"); got != 3 {
		t.Fatalf("Score = %d, want 3 (2 + 1)", got)
	}

	// Calling Score repeatedly must not mutate history — a real bug risk
	// since pruneEvents compacts in place.
	if got := b.Score("203.0.113.20"); got != 3 {
		t.Fatalf("Score on second call = %d, want 3 (unchanged)", got)
	}
	if len(b.hist["203.0.113.20"]) != 2 {
		t.Fatalf("hist length = %d after Score calls, want unchanged at 2", len(b.hist["203.0.113.20"]))
	}

	// An IP with no history at all scores 0, not an error/panic.
	if got := b.Score("203.0.113.21"); got != 0 {
		t.Fatalf("Score for unknown IP = %d, want 0", got)
	}

	// Advance the clock past the window: the same events must no longer
	// count, without Record ever having pruned them itself.
	b2, _ := testBanner(db, now.Add(11*time.Minute))
	b2.hist = b.hist
	if got := b2.Score("203.0.113.20"); got != 0 {
		t.Fatalf("Score after window expiry = %d, want 0", got)
	}
}

func TestCriticalRuleRanges(t *testing.T) {
	for id, want := range map[int]bool{
		930100:  true,  // LFI
		932160:  true,  // RCE
		941100:  true,  // XSS
		942100:  true,  // SQLi
		944100:  true,  // Java injection
		920350:  false, // protocol enforcement
		949110:  false, // anomaly evaluation
		913100:  false, // scanner detection
		2000010: true,  // virtual patch
		1000001: false, // operator custom rule
	} {
		if got := criticalRule(id); got != want {
			t.Errorf("criticalRule(%d) = %v, want %v", id, got, want)
		}
	}
}

func TestSweepPrunesHistoryAndDedupe(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	b, _ := testBanner(newFakeStore(), now)
	window := time.Duration(b.cfg.WindowMinutes) * time.Minute
	b.hist["old"] = []event{{t: now.Add(-2 * window), pts: 1}}
	b.hist["mixed"] = []event{{t: now.Add(-2 * window), pts: 1}, {t: now, pts: 2}}
	b.banned["stale"] = now.Add(-2 * time.Hour)
	b.banned["recent"] = now
	b.sweep()
	if _, ok := b.hist["old"]; ok {
		t.Error("fully stale history kept")
	}
	if len(b.hist["mixed"]) != 1 {
		t.Errorf("mixed history = %v", b.hist["mixed"])
	}
	if _, ok := b.banned["stale"]; ok {
		t.Error("stale dedupe marker kept")
	}
	if _, ok := b.banned["recent"]; !ok {
		t.Error("recent dedupe marker dropped")
	}
}

func TestNewStartsAndStops(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/ab.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b := New(db, func() {}, nil)
	b.Stop()
	b.Stop() // idempotent
	if !b.cfg.Enabled {
		t.Error("default config should be enabled")
	}
}

func TestHoneypotBansOnFirstHit(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 3, 9, 16, 12, 0, time.UTC)
	b, _ := testBanner(db, now)

	b.Record(storage.RequestLog{Timestamp: now, RealIP: "203.0.113.30", Action: "honeypot", Status: 404})
	if db.rules[":203.0.113.30"] != "block" {
		t.Fatal("one honeypot hit should ban")
	}
	if note := db.banNote("203.0.113.30"); !strings.Contains(note, "1 honeypot hit") {
		t.Errorf("note = %q, want honeypot breakdown", note)
	}
	b.Record(storage.RequestLog{Timestamp: now, RealIP: "10.0.0.5", Action: "honeypot", Status: 404})
	if db.rules[":10.0.0.5"] != "" {
		t.Fatal("private IPs are never banned, honeypot or not")
	}
}

func TestIPv6ScoredAndBannedByPrefix(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 3, 9, 16, 12, 0, time.UTC)
	b, notified := testBanner(db, now)

	// Ten rate-limited requests from ten addresses in one /64: one client.
	for i := 0; i < 10; i++ {
		ip := "2001:db8:1:2::" + itoa(i+1)
		if i == 5 && b.Score("2001:db8:1:2:ffff::9") != 5 {
			t.Fatalf("Score of another address in the /64 = %d, want 5", b.Score("2001:db8:1:2:ffff::9"))
		}
		b.Record(blockedEvent(ip, "rate_limited", 0, now.Add(time.Duration(i)*time.Second)))
	}
	if db.rules[":2001:db8:1:2::/64"] != "block" {
		t.Fatalf("rules = %v, want the /64 banned", db.rules)
	}
	if len(*notified) != 1 {
		t.Errorf("notified = %v, want one alert", *notified)
	}
	// A neighbouring /64 is a different client.
	if b.Score("2001:db8:1:3::1") != 0 {
		t.Error("score leaked into the next /64")
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// TestCrossSiteSubresourceDoesNotScore pins issue #156: a third-party page
// making a visitor's browser fetch payload URLs must not get them banned,
// while a top-level navigation still scores.
func TestCrossSiteSubresourceDoesNotScore(t *testing.T) {
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		headers string
		banned  bool
	}{
		{"no fetch metadata", `{"Accept":"*/*"}`, true},
		{"cross-site image", `{"Sec-Fetch-Site":"cross-site","Sec-Fetch-Mode":"no-cors","Sec-Fetch-Dest":"image"}`, false},
		{"cross-site iframe", `{"Sec-Fetch-Site":"cross-site","Sec-Fetch-Mode":"navigate","Sec-Fetch-Dest":"iframe"}`, false},
		{"cross-site top-level navigation", `{"Sec-Fetch-Site":"cross-site","Sec-Fetch-Mode":"navigate","Sec-Fetch-Dest":"document"}`, true},
		{"same-origin fetch", `{"Sec-Fetch-Site":"same-origin","Sec-Fetch-Mode":"cors","Sec-Fetch-Dest":"empty"}`, true},
	}
	for _, tc := range cases {
		db := newFakeStore()
		b, _ := testBanner(db, now)
		for i := 0; i < 2; i++ {
			e := blockedEvent("203.0.113.7", "deny", 942100, now.Add(time.Duration(i)*time.Second))
			e.HeadersJSON = tc.headers
			b.Record(e)
		}
		if got := db.rules[":203.0.113.7"] == "block"; got != tc.banned {
			t.Errorf("%s: banned = %v, want %v", tc.name, got, tc.banned)
		}
	}
}

func TestBansExpire(t *testing.T) {
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	db := newFakeStore()
	b, _ := testBanner(db, now)
	reloaded := false
	b.reload = func() { reloaded = true }
	b.expire()
	if !db.expiredBefore.Equal(now.Add(-24*time.Hour)) || !reloaded {
		t.Errorf("cutoff = %v reloaded = %v, want 24h before now and a reload", db.expiredBefore, reloaded)
	}

	db = newFakeStore()
	db.cfg.BanHours = 0
	b, _ = testBanner(db, now)
	b.expire()
	if !db.expiredBefore.IsZero() {
		t.Error("BanHours 0 must keep bans forever")
	}
}

func TestLeakedPasswordScores(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 3, 9, 16, 12, 0, time.UTC)
	b, _ := testBanner(db, now)

	// Logged (not blocked) and blocked hits both score: 5 x 2 points.
	for i := range 5 {
		action := "leaked_password:log"
		if i%2 == 1 {
			action = "leaked_password:block"
		}
		b.Record(storage.RequestLog{Timestamp: now, RealIP: "203.0.113.40", Action: action, Blocked: i%2 == 1, Status: 200})
		if banned := db.rules[":203.0.113.40"] == "block"; banned != (i == 4) {
			t.Fatalf("after %d hits banned=%v", i+1, banned)
		}
	}
	if note := db.banNote("203.0.113.40"); !strings.Contains(note, "5 breached passwords") {
		t.Errorf("note = %q, want breached-password breakdown", note)
	}
}

// TestMalwareScores pins issue #340: a flagged upload is a critical hit
// (5 points), logged or blocked, so two ban at the default threshold.
func TestMalwareScores(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 3, 9, 16, 12, 0, time.UTC)
	b, _ := testBanner(db, now)
	b.Record(storage.RequestLog{Timestamp: now, RealIP: "203.0.113.42", Action: "malware_upload:log Eicar", Status: 200})
	if db.rules[":203.0.113.42"] == "block" {
		t.Fatal("banned after one hit")
	}
	b.Record(storage.RequestLog{Timestamp: now, RealIP: "203.0.113.42", Action: "malware_upload Eicar", Blocked: true, Status: 403})
	if db.rules[":203.0.113.42"] != "block" {
		t.Fatal("not banned after two flagged uploads")
	}
	// A failed scan isn't evidence of anything.
	for range 5 {
		b.Record(storage.RequestLog{Timestamp: now, RealIP: "203.0.113.43", Action: "malware_scan_error", Status: 200})
	}
	if db.rules[":203.0.113.43"] == "block" {
		t.Error("scan errors scored")
	}
}

// TestJWTScores pins issue #279: invalid edge tokens score 1 point each,
// logged or blocked.
func TestJWTScores(t *testing.T) {
	db := newFakeStore()
	now := time.Date(2026, 7, 3, 9, 16, 12, 0, time.UTC)
	b, _ := testBanner(db, now)
	for i := range 10 {
		action, blocked := "jwt_invalid:log", false
		if i%2 == 1 {
			action, blocked = "jwt_invalid", true
		}
		b.Record(storage.RequestLog{Timestamp: now, RealIP: "203.0.113.41", Action: action, Blocked: blocked, Status: 401})
		if banned := db.rules[":203.0.113.41"] == "block"; banned != (i == 9) {
			t.Fatalf("after %d hits banned=%v", i+1, banned)
		}
	}
	if note := db.banNote("203.0.113.41"); !strings.Contains(note, "10 invalid tokens") {
		t.Errorf("note = %q, want invalid-token breakdown", note)
	}
}

// TestBadStatusScores pins issue #193: a run of backend 404s from one IP
// bans once bad-status scoring is on, and the reason shows the count.
func TestBadStatusScores(t *testing.T) {
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	probe := func(ip, p string, status int) storage.RequestLog {
		return storage.RequestLog{Timestamp: now, RealIP: ip, Path: p, Status: status}
	}
	crossSite := probe("203.0.113.5", "/wp-admin", 404)
	crossSite.HeadersJSON = `{"Sec-Fetch-Site":"cross-site","Sec-Fetch-Mode":"no-cors","Sec-Fetch-Dest":"image"}`
	crawler := probe("203.0.113.6", "/old-page", 404)
	crawler.Exempt = true

	for _, tc := range []struct {
		name    string
		enabled bool
		req     storage.RequestLog
		ban     bool
	}{
		{"404 probes ban", true, probe("203.0.113.1", "/.env", 404), true},
		{"off by default", false, probe("203.0.113.2", "/.env", 404), false},
		{"code not in list", true, probe("203.0.113.3", "/.env", 500), false},
		{"missing static asset", true, probe("203.0.113.4", "/favicon.ico", 404), false},
		{"cross-site subresource", true, crossSite, false},
		{"verified crawler", true, crawler, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeStore()
			db.cfg.BadStatusEnabled = tc.enabled
			b, _ := testBanner(db, now)
			for i := 0; i < 30; i++ {
				b.Record(tc.req)
			}
			ip := tc.req.RealIP
			if got := db.rules[":"+ip] == "block"; got != tc.ban {
				t.Fatalf("banned = %v, want %v", got, tc.ban)
			}
			if tc.ban && !strings.Contains(db.banNote(ip), "10 bad responses (404)") {
				t.Errorf("note = %q, want the bad-response count", db.banNote(ip))
			}
		})
	}
}

// A ban must be in the in-memory blocklist before the DB is touched, and a
// failing DB write is retried without lifting it (#260).
func TestBanAppliesInMemoryBeforeDB(t *testing.T) {
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	const ip = "203.0.113.9"
	attack := func(b *Banner) {
		for range 5 {
			b.Record(blockedEvent(ip, "deny", 942100, now))
		}
	}

	for _, tc := range []struct {
		name         string
		failAdds     int
		memoryRule   bool // the in-memory list already has a rule: hold says no
		dbRule       string
		wantHeld     bool // still held when ban returns
		wantDBBlock  bool
		wantNotified int
		wantSleeps   int
	}{
		{name: "db healthy", wantDBBlock: true, wantNotified: 1},
		{name: "db fails twice", failAdds: 2, wantDBBlock: true, wantNotified: 1, wantSleeps: 2},
		{name: "db never recovers", failAdds: 99, wantHeld: true, wantNotified: 1, wantSleeps: len(banRetry)},
		{name: "existing rule in memory", memoryRule: true},
		{name: "existing rule only in db", dbRule: "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeStore()
			db.failAdds = tc.failAdds
			if tc.dbRule != "" {
				db.rules[":"+ip] = tc.dbRule
			}
			b, notified := testBanner(db, now)
			held, sleeps := false, 0
			b.SetMemoryBan(func(string) bool {
				if db.rules[":"+ip] == "block" {
					t.Error("DB written before the in-memory ban")
				}
				held = !tc.memoryRule
				return held
			}, func(string) { held = false })
			b.sleep = func(time.Duration) bool {
				if !held {
					t.Error("ban lifted while the DB write was being retried")
				}
				sleeps++
				return true
			}
			attack(b)

			if held != tc.wantHeld || (db.rules[":"+ip] == "block") != tc.wantDBBlock ||
				len(*notified) != tc.wantNotified || sleeps != tc.wantSleeps {
				t.Errorf("held=%v dbRule=%q notified=%d sleeps=%d", held, db.rules[":"+ip], len(*notified), sleeps)
			}
		})
	}
}

// TestMQTTScores pins issue #406: malformed packets count 2, refused
// CONNECTs and limits 1, and a passed CONNECT or a broker fault nothing.
func TestMQTTScores(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		action  string
		blocked bool
		score   int
	}{
		{"mqtt_malformed:connect", true, 2},
		{"mqtt_refused:connect_rate", true, 1},
		{"mqtt_violation:inflight", true, 1},
		{"mqtt_connect", false, 0},
		{"mqtt_broker_error", false, 0},
	} {
		t.Run(tt.action, func(t *testing.T) {
			b, _ := testBanner(newFakeStore(), now)
			b.Record(storage.RequestLog{Timestamp: now, RealIP: "198.23.130.204", Action: tt.action, Blocked: tt.blocked, Status: 400})
			if got := b.Score("198.23.130.204"); got != tt.score {
				t.Fatalf("score = %d, want %d", got, tt.score)
			}
		})
	}
}

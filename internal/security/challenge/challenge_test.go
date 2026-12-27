package challenge

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testVisitorID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
const testIP = "203.0.113.7"

// solvePoW brute-forces the challenge like the browser does (~256 tries).
func solvePoW(nonce string) uint64 {
	for sol := uint64(0); ; sol++ {
		h := sha256.Sum256([]byte(nonce + strconv.FormatUint(sol, 10)))
		if h[0] == 0x00 {
			return sol
		}
	}
}

func TestCookieCarriesVisitorID(t *testing.T) {
	c := New("secret", 3600, 5)
	expiry := time.Now().Unix() + 3600

	value := c.buildCookieValue(expiry, testIP, testVisitorID)
	vid, ok := c.parseCookie(value, testIP)
	if !ok {
		t.Fatal("freshly built cookie did not verify")
	}
	if vid != testVisitorID {
		t.Fatalf("parseCookie visitor ID = %q, want %q", vid, testVisitorID)
	}

	// Empty visitor ID (fingerprint blocked/failed) still verifies.
	vid, ok = c.parseCookie(c.buildCookieValue(expiry, testIP, ""), testIP)
	if !ok || vid != "" {
		t.Fatalf("empty-vid cookie: vid=%q ok=%v, want \"\" true", vid, ok)
	}
}

func TestCookieVisitorIDTamperRejected(t *testing.T) {
	c := New("secret", 3600, 5)
	expiry := time.Now().Unix() + 3600
	value := c.buildCookieValue(expiry, testIP, testVisitorID)

	// Swap in a different visitor ID without re-signing.
	parts := strings.Split(value, ".")
	parts[1] = "ffffffffffffffffffffffffffffffff"
	forged := strings.Join(parts, ".")
	if _, ok := c.parseCookie(forged, testIP); ok {
		t.Fatal("cookie with swapped visitor ID must not verify")
	}
	if c.HeldPass(cookieReq(forged)) {
		t.Fatal("cookie with swapped visitor ID must not count as a held pass")
	}
}

func cookieReq(value string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: value})
	return r
}

// TestHeldPass pins issue #345: a cookie this server issued is recognised
// from any IP and up to returningGrace past expiry, but never passes there.
func TestHeldPass(t *testing.T) {
	c := New("secret", 3600, 5)
	other := New("other-secret", 3600, 5)
	now := time.Now().Unix()
	valid := c.buildCookieValue(now+3600, testIP, testVisitorID)
	parts := strings.Split(valid, ".")
	cases := []struct {
		name  string
		value string
		held  bool
		pass  bool // parseCookie from 198.51.100.8, never testIP
	}{
		{"same cookie from another ip", valid, true, false},
		{"pass expired, inside grace", c.buildCookieValue(now-3600, testIP, testVisitorID), true, false},
		{"past grace", c.buildCookieValue(now-returningGrace-60, testIP, testVisitorID), false, false},
		{"other server's cookie", other.buildCookieValue(now+3600, testIP, testVisitorID), false, false},
		{"pre-#345 three-part cookie", strings.Join(parts[:3], "."), false, false},
		{"forged held sig", strings.Join(append(parts[:3:3], "00000000000000000000000000000000"), "."), false, false},
		{"expiry moved", fmt.Sprint(now+999999) + valid[len(parts[0]):], false, false},
		{"garbage", "1.x.y.z", false, false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if got := c.HeldPass(cookieReq(tt.value)); got != tt.held {
				t.Errorf("HeldPass = %v, want %v", got, tt.held)
			}
			if _, ok := c.parseCookie(tt.value, "198.51.100.8"); ok != tt.pass {
				t.Errorf("parseCookie from another IP = %v, want %v", ok, tt.pass)
			}
		})
	}
	if c.HeldPass(httptest.NewRequest(http.MethodGet, "/", nil)) {
		t.Error("no cookie must not be a held pass")
	}
}

// TestPassedSince: a pass counts only if it was solved at or after the time
// given (issue #400); solve time is expiry minus the TTL.
func TestPassedSince(t *testing.T) {
	c := New("secret", 3600, 5)
	solved := time.Now().Add(-10 * time.Minute)
	r := cookieReq(c.buildCookieValue(solved.Unix()+3600, testIP, ""))
	for _, tt := range []struct {
		name  string
		since time.Time
		ip    string
		want  bool
	}{
		{"flagged before the solve", solved.Add(-time.Minute), testIP, true},
		{"flagged at the solve", solved, testIP, true},
		{"flagged after the solve", solved.Add(time.Minute), testIP, false},
		{"another client", solved.Add(-time.Minute), "198.51.100.8", false},
	} {
		if got := c.PassedSince(r, tt.ip, tt.since); got != tt.want {
			t.Errorf("%s: PassedSince = %v, want %v", tt.name, got, tt.want)
		}
	}
	if c.PassedSince(httptest.NewRequest(http.MethodGet, "/", nil), testIP, solved) {
		t.Error("no cookie passed")
	}
}

// TestCookieBoundToClient pins issue #312: a solved cookie works only from
// the client key it was issued to (the same IPv6 /64 is the same client),
// and the pre-binding "expiry.sig" format is refused.
func TestCookieBoundToClient(t *testing.T) {
	c := New("secret", 3600, 5)
	expiry := time.Now().Unix() + 3600
	cases := []struct {
		issued, from string
		want         bool
	}{
		{testIP, testIP, true},
		{testIP, "198.51.100.8", false},
		{"2001:db8:1:2::1", "2001:db8:1:2::ffff", true},
		{"2001:db8:1:2::1", "2001:db8:1:3::1", false},
	}
	for _, tt := range cases {
		if _, ok := c.parseCookie(c.buildCookieValue(expiry, tt.issued, testVisitorID), tt.from); ok != tt.want {
			t.Errorf("issued to %s, sent from %s: ok=%v, want %v", tt.issued, tt.from, ok, tt.want)
		}
	}

	// Neither a three-part cookie from before issue #345 nor one whose
	// IP-free MAC is broken passes, so one string passes per issued cookie.
	full := c.buildCookieValue(expiry, testIP, testVisitorID)
	if _, ok := c.parseCookie(full[:strings.LastIndex(full, ".")], testIP); ok {
		t.Error("pre-#345 three-part cookie must not pass")
	}
	if _, ok := c.parseCookie(full[:len(full)-1]+"x", testIP); ok {
		t.Error("cookie with a broken IP-free MAC must not pass")
	}

	legacy := fmt.Sprintf("%d.%s", expiry, newTestMAC(c.secret, fmt.Sprintf("cz-pass:%d", expiry)))
	if _, ok := c.parseCookie(legacy, testIP); ok {
		t.Fatal("legacy two-part cookie must be refused")
	}
}

func TestSanitizeVisitorID(t *testing.T) {
	cases := map[string]string{
		testVisitorID:                 testVisitorID, // normal FingerprintJS hash
		"":                            "",
		"short":                       "", // below minimum length
		"has.dot.inside01":            "", // would break the cookie format
		"<script>xx</script>abcdefgh": "", // junk
	}
	for in, want := range cases {
		if got := sanitizeVisitorID(in); got != want {
			t.Errorf("sanitizeVisitorID(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestVerifyFlowEndToEnd solves a real challenge, posts it with a visitor ID,
// and checks the issued cookie authenticates and yields that ID.
func TestVerifyFlowEndToEnd(t *testing.T) {
	c := New("secret", 3600, 5)

	nonce := "74657374"
	exp := time.Now().Unix() + 120
	body, _ := json.Marshal(map[string]any{
		"nonce":      nonce,
		"exp":        exp,
		"sig":        c.signNonce(nonce, exp),
		"solution":   solvePoW(nonce),
		"visitor_id": testVisitorID,
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/_cz/verify", bytes.NewReader(body))
	c.ServeVerify(rec, req, testIP)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify returned %d: %s", rec.Code, rec.Body.String())
	}

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}

	follow := httptest.NewRequest(http.MethodGet, "/", nil)
	follow.AddCookie(cookies[0])
	if !c.PassedChallenge(follow, testIP) {
		t.Fatal("request with issued cookie did not pass the challenge gate")
	}
	if c.PassedChallenge(follow, "198.51.100.8") {
		t.Fatal("issued cookie passed the gate from another client")
	}
	if got := c.VisitorID(follow, testIP); got != testVisitorID {
		t.Fatalf("VisitorID() = %q, want %q", got, testVisitorID)
	}
}

func TestFirstAutomationSignal(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{"none", nil, ""},
		{"empty slice", []string{}, ""},
		{"single known", []string{"webdriver"}, "webdriver"},
		{"unknown ignored", []string{"totally-legit", "chrome"}, ""},
		{"known after unknown", []string{"junk", "cdc"}, "cdc"},
		{"first known wins", []string{"selenium", "phantom"}, "selenium"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := firstAutomationSignal(tc.in); got != tc.want {
				t.Errorf("firstAutomationSignal(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestVerifyRefusesAutomation posts a fully valid, solved challenge that also
// reports an automation-leakage signal, and checks the server refuses the
// bypass cookie (so the client stays challenged and can't scrape).
func TestVerifyRefusesAutomation(t *testing.T) {
	c := New("secret", 3600, 5)
	nonce := "6175746f6d6174"
	exp := time.Now().Unix() + 120

	post := func(automation []string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"nonce":      nonce,
			"exp":        exp,
			"sig":        c.signNonce(nonce, exp),
			"solution":   solvePoW(nonce),
			"visitor_id": testVisitorID,
			"automation": automation,
		})
		rec := httptest.NewRecorder()
		c.ServeVerify(rec, httptest.NewRequest(http.MethodPost, "/_cz/verify", bytes.NewReader(body)), testIP)
		return rec
	}

	// A leaked automation signal must be refused with no cookie issued.
	rec := post([]string{"webdriver"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("verify with webdriver signal returned %d, want 403", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("no bypass cookie must be issued to an automated browser")
	}

	// An unrecognized token is ignored — a genuine solve still passes.
	rec = post([]string{"just-a-normal-string"})
	if rec.Code != http.StatusOK {
		t.Fatalf("verify with unknown token returned %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 1 {
		t.Fatal("valid solve with no real automation signal must issue a cookie")
	}
}

// TestServePageRenders requests a real signed challenge URL and checks the
// page renders with the visitor's host, the reference ID, and the logo.
func TestServePageRenders(t *testing.T) {
	c := New("secret", 3600, 5)

	req := httptest.NewRequest(http.MethodGet, c.ChallengeURL("/account"), nil)
	req.Host = "app.example.com"
	rec := httptest.NewRecorder()
	c.ServePage(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("ServePage returned %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"app.example.com",       // visitor's domain is the headline
		"Reference ID:",         // nonce-derived support reference
		"/_cz/logo.svg",         // favicon + wordmark + footer logo
		"/_cz/fp.js",            // fingerprint bundle still loaded
		"detectAutomation",      // automated-browser leakage probe ships in the page
		"Checking your browser", // headline copy
	} {
		if !strings.Contains(body, want) {
			t.Errorf("challenge page missing %q", want)
		}
	}
}

func TestServeFingerprintJS(t *testing.T) {
	c := New("secret", 3600, 5)
	rec := httptest.NewRecorder()
	c.ServeFingerprintJS(rec, httptest.NewRequest(http.MethodGet, "/_cz/fp.js", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("fp.js: status %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("FingerprintJS")) {
		t.Error("served bundle does not look like FingerprintJS")
	}
}

// newTestMAC mirrors the production HMAC construction for building legacy
// cookies in tests without exporting internals.
func newTestMAC(secret, input string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprint(mac, input)
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// TestBypassCookieSecureFlag checks the bypass cookie carries the Secure flag
// exactly when the solve arrived over TLS (directly or via a trusted
// TLS-terminating proxy's X-Forwarded-Proto), and never on plain HTTP.
func TestBypassCookieSecureFlag(t *testing.T) {
	c := New("secret", 3600, 5)

	solveN := 0
	solve := func(mutate func(*http.Request)) *http.Cookie {
		t.Helper()
		// Distinct nonce per solve — each one is single-use.
		solveN++
		nonce := fmt.Sprintf("securetest%02d", solveN)
		exp := time.Now().Unix() + 120
		body, _ := json.Marshal(map[string]any{
			"nonce":    nonce,
			"exp":      exp,
			"sig":      c.signNonce(nonce, exp),
			"solution": solvePoW(nonce),
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_cz/verify", bytes.NewReader(body))
		mutate(req)
		c.ServeVerify(rec, req, testIP)
		if rec.Code != http.StatusOK {
			t.Fatalf("verify returned %d: %s", rec.Code, rec.Body.String())
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		return cookies[0]
	}

	if ck := solve(func(r *http.Request) {}); ck.Secure {
		t.Error("plain-HTTP solve issued a Secure cookie — browsers would drop it")
	}
	if ck := solve(func(r *http.Request) { r.TLS = &tls.ConnectionState{} }); !ck.Secure {
		t.Error("TLS solve issued a cookie without the Secure flag")
	}
	if ck := solve(func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") }); !ck.Secure {
		t.Error("X-Forwarded-Proto https solve issued a cookie without the Secure flag")
	}
}

// TestVerifyReplayRejected solves a challenge once, then replays the exact
// same (nonce, exp, sig, solution) tuple within its validity window: the
// first POST mints a cookie, the replay must get 403 and no cookie.
func TestVerifyReplayRejected(t *testing.T) {
	c := New("secret", 3600, 5)

	nonce := "7265706c6179"
	exp := time.Now().Unix() + 120
	body, _ := json.Marshal(map[string]any{
		"nonce":    nonce,
		"exp":      exp,
		"sig":      c.signNonce(nonce, exp),
		"solution": solvePoW(nonce),
	})

	rec := httptest.NewRecorder()
	c.ServeVerify(rec, httptest.NewRequest(http.MethodPost, "/_cz/verify", bytes.NewReader(body)), testIP)
	if rec.Code != http.StatusOK || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("first solve: code=%d cookies=%d, want 200 with 1 cookie", rec.Code, len(rec.Result().Cookies()))
	}

	rec = httptest.NewRecorder()
	c.ServeVerify(rec, httptest.NewRequest(http.MethodPost, "/_cz/verify", bytes.NewReader(body)), testIP)
	if rec.Code != http.StatusForbidden {
		t.Errorf("replayed solve returned %d, want 403", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("replayed solve must not mint a second bypass cookie")
	}
}

// TestVerifyBodyCapped posts an oversized JSON body and checks the decoder
// stops at the MaxBytesReader cap instead of buffering it.
func TestVerifyBodyCapped(t *testing.T) {
	c := New("secret", 3600, 5)
	huge := `{"nonce":"` + strings.Repeat("a", 1<<20) + `"}`
	rec := httptest.NewRecorder()
	c.ServeVerify(rec, httptest.NewRequest(http.MethodPost, "/_cz/verify", strings.NewReader(huge)), testIP)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("oversized verify body returned %d, want 400", rec.Code)
	}
}

func TestLocalRedirect(t *testing.T) {
	for in, want := range map[string]string{
		"/":                          "/",
		"/shop/cart?id=1&x=%2F%2F":   "/shop/cart?id=1&x=%2F%2F",
		"":                           "/",
		"javascript:alert(1)":        "/",
		"https://evil.com":           "/",
		"//evil.com":                 "/",
		"/\\evil.com":                "/",
		"/\t/evil.com":               "/",
		"/\n/evil.com":               "/",
		" /x":                        "/",
		"JaVaScRiPt:alert(1)//\x00/": "/",
	} {
		if got := localRedirect(in); got != want {
			t.Errorf("localRedirect(%q) = %q, want %q", in, got, want)
		}
	}
}

// A signed challenge link with a tampered r must not carry it into the page.
func TestServePageDropsForeignRedirect(t *testing.T) {
	c := New("secret", 3600, 5)
	u := strings.Replace(c.ChallengeURL("/ok"), "r=%2Fok", "r="+url.QueryEscape("javascript:alert(1)"), 1)
	rec := httptest.NewRecorder()
	c.ServePage(rec, httptest.NewRequest(http.MethodGet, u, nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "javascript:") || !strings.Contains(body, `"redirect":"/"`) {
		t.Fatalf("status %d, page still carries attacker redirect or lacks fallback", rec.Code)
	}
}

// The config is embedded straight into the page script (issue #176), so a
// redirect path must not be able to close that script or break out of its
// string.
func TestServePageEscapesRedirectInScript(t *testing.T) {
	for _, r := range []string{
		"/a</script><script>alert(1)</script>",
		`/a"};alert(1);//`,
		"/a<!--",
	} {
		c := New("secret", 3600, 5)
		rec := httptest.NewRecorder()
		c.ServePage(rec, httptest.NewRequest(http.MethodGet, c.ChallengeURL(r), nil))
		body := rec.Body.String()
		if rec.Code != http.StatusOK {
			t.Fatalf("%q: status %d", r, rec.Code)
		}
		if strings.Count(body, "</script>") != strings.Count(pageHTML, "</script>") ||
			strings.Contains(body, `/a"};`) || strings.Contains(body, "<!--") {
			t.Errorf("%q: redirect escaped its script context", r)
		}
	}
}

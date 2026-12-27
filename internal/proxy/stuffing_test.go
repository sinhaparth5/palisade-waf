package proxy_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"palisade/internal/security/challenge"
	"palisade/internal/storage"

	"github.com/labstack/echo/v5"
)

// solvedPass solves ch's challenge as clientIP and returns the pass cookie.
func solvedPass(t *testing.T, ch *challenge.Challenger, clientIP string) *http.Cookie {
	t.Helper()
	u, _ := url.Parse(ch.ChallengeURL("/login"))
	q := u.Query()
	nonce := q.Get("n")
	exp, _ := strconv.ParseInt(q.Get("exp"), 10, 64)
	sol := uint64(0)
	for ; sha256.Sum256([]byte(nonce + strconv.FormatUint(sol, 10)))[0] != 0; sol++ {
	}
	body, _ := json.Marshal(map[string]any{"nonce": nonce, "exp": exp, "sig": q.Get("sig"), "solution": sol})
	rec := httptest.NewRecorder()
	ch.ServeVerify(rec, httptest.NewRequest(http.MethodPost, "/_cz/verify", bytes.NewReader(body)), clientIP)
	if rec.Code != http.StatusOK || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	return rec.Result().Cookies()[0]
}

// TestCredentialStuffing (issue #400): failed logins count per username
// across IPs; past the limit a login is tagged (log) or needs a challenge
// solved since the limit was reached (enforce). Usernames never reach the log.
func TestCredentialStuffing(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.PostForm.Get("password") {
		case "right":
			w.WriteHeader(http.StatusOK)
		case "redir":
			http.Redirect(w, r, "/login?error=1", http.StatusFound)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer backend.Close()

	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 100)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	svc := reg.List()[0]
	if err := db.SetServiceBotMode(svc.ID, "off"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetServiceLoginPaths(svc.ID, []string{"/login"}); err != nil {
		t.Fatal(err)
	}
	set := func(s storage.Stuffing) {
		t.Helper()
		s.FailStatus, s.FailLocation, s.WindowMins = []int{401}, "/login?error", 10
		if err := db.SetServiceStuffing(svc.ID, s); err != nil {
			t.Fatal(err)
		}
		if err := reg.Reload(db); err != nil {
			t.Fatal(err)
		}
	}
	e := echo.New()
	ip := 0
	do := func(user, password string, pass *http.Cookie, fromIP int) (int, string) {
		t.Helper()
		if fromIP == 0 {
			ip++
			fromIP = ip
		}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username="+user+"&password="+password))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113." + strconv.Itoa(fromIP) + ":1234"
		if pass != nil {
			req.AddCookie(pass)
		}
		rec := httptest.NewRecorder()
		_ = h.Handle(e.NewContext(req, rec))
		select {
		case l := <-logs:
			if dump := fmt.Sprintf("%+v", l); strings.Contains(dump, user) {
				t.Errorf("username reached the request log: %s", dump)
			}
			return rec.Code, l.Action
		case <-time.After(2 * time.Second):
			t.Fatal("no request logged")
			return 0, ""
		}
	}

	// Log mode: three failures for one username from three IPs, by status
	// or by redirect, flag the fourth attempt from a fourth IP.
	set(storage.Stuffing{Mode: "log", UserLimit: 3})
	for _, pw := range []string{"x", "redir", "y"} {
		if _, action := do("alice-7f3k", pw, nil, 0); action != "" {
			t.Fatalf("under the limit tagged %q", action)
		}
	}
	if code, action := do("ALICE-7f3k", "right", nil, 0); code != http.StatusOK || action != "credential_stuffing:user:log" {
		t.Fatalf("over the limit: %d %q, want 200 credential_stuffing:user:log", code, action)
	}
	if _, action := do("bob-9q2m", "x", nil, 0); action != "" {
		t.Fatalf("another username tagged %q", action)
	}

	// Many usernames, one try each: the service-wide limit.
	set(storage.Stuffing{Mode: "log", ServiceLimit: 2})
	do("carl-1", "x", nil, 0)
	do("dana-2", "x", nil, 0)
	if _, action := do("emma-3", "right", nil, 0); action != "credential_stuffing:service:log" {
		t.Fatalf("service limit: %q", action)
	}

	// Enforce: a pass solved before the username was flagged no longer
	// counts; a fresh one does. Pass times are in whole seconds.
	ch := challenge.New("test-secret", 3600, 5)
	h.ReloadBotProtection(ch)
	set(storage.Stuffing{Mode: "enforce", UserLimit: 3})
	const client = 200
	old := solvedPass(t, ch, "203.0.113.200")
	time.Sleep(1100 * time.Millisecond)
	for range 3 {
		if code, _ := do("erin-5v8w", "x", old, client); code != http.StatusUnauthorized {
			t.Fatalf("under the limit: %d, want the backend's 401", code)
		}
	}
	if code, action := do("erin-5v8w", "right", old, client); code != http.StatusTemporaryRedirect || action != "credential_stuffing:user" {
		t.Fatalf("old pass over the limit: %d %q, want 307 credential_stuffing:user", code, action)
	}
	if code, _ := do("finn-3h6p", "right", old, client); code != http.StatusOK {
		t.Fatalf("old pass, other username: %d, want 200", code)
	}
	// Another IP, since the login limit allows 5 posts at once per client.
	fresh := solvedPass(t, ch, "203.0.113.201")
	if code, _ := do("erin-5v8w", "right", fresh, client+1); code != http.StatusOK {
		t.Fatalf("fresh pass: %d, want 200", code)
	}
}

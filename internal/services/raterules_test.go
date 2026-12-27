package services

import (
	"net/http/httptest"
	"testing"

	"palisade/internal/security/ratelimit"

	"palisade/internal/storage"
)

func TestParseRateRules(t *testing.T) {
	rules, err := ParseRateRules("# comment\n\npost /reset* 5/h 3\n* /search 2 10\nGET /export 10/m 2")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 || rules[0].Method != "POST" || rules[0].Prefix != "/reset" || rules[0].RPS != 5.0/3600 || rules[0].Burst != 3 ||
		rules[0].Text != "POST /reset 5/h 3" || rules[1].RPS != 2 || rules[2].RPS != 10.0/60 {
		t.Fatalf("got %+v", rules)
	}
	for _, bad := range []string{
		"POST /reset 5/h", "PO-ST /x 1 1", "POST reset 1 1", "POST /a*b 1 1",
		"POST /x 0 1", "POST /x -1 1", "POST /x 5/d 1", "POST /x abc 1", "POST /x 1 0", "POST /x 1 x",
		"POST /x 1 1 header:X-Key", "POST /x 1 1 key=", "POST /x 1 1 key=header:", "POST /x 1 1 key=query:k",
		"POST /x 1 1 key=jwt:email", "POST /x 1 1 key=header:a/b", "POST /x 1 1 key=ip extra",
	} {
		if _, err := ParseRateRules(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseRateRuleKeys(t *testing.T) {
	rules, err := ParseRateRules("POST /login 5/m 5 key=header:x-api-key\nGET /a 1 1 key=cookie:sid\n* /b 1 1 key=jwt:sub")
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct{ key, text string }{
		{"header:X-Api-Key", "POST /login 5/m 5 key=header:X-Api-Key"},
		{"cookie:sid", "GET /a 1 1 key=cookie:sid"},
		{"jwt:sub", "* /b 1 1 key=jwt:sub"},
	} {
		if rules[i].Key != want.key || rules[i].Text != want.text {
			t.Errorf("rule %d: %q %q", i, rules[i].Key, rules[i].Text)
		}
	}
}

// allow runs one request through the rule matching method and path.
func allow(t *testing.T, r *Registry, method, path, ip, sub string, hdr map[string]string) ratelimit.Result {
	t.Helper()
	rule := r.MatchPath("svc", method, path)
	if rule == nil {
		t.Fatalf("%s %s: no rule", method, path)
	}
	req := httptest.NewRequest(method, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return rule.Allow(req, ip, sub)
}

// TestRateRuleKeys: a keyed rule counts per value across IPs, hashes the
// value, and falls back to the IP when the value is missing.
func TestRateRuleKeys(t *testing.T) {
	r := &Registry{rateRules: buildRateRules(map[int]string{1: "POST /h 1/h 1 key=header:X-Key\nPOST /c 1/h 1 key=cookie:sid\nPOST /j 1/h 1 key=jwt:sub"},
		[]storage.Service{{ID: 1, Name: "svc"}})}
	defer stopRateRules(r.rateRules)

	key := map[string]string{"X-Key": "secret"}
	if !allow(t, r, "POST", "/h", "1.1.1.1", "", key).Allowed {
		t.Fatal("first keyed request limited")
	}
	if allow(t, r, "POST", "/h", "2.2.2.2", "", key).Allowed {
		t.Fatal("same key from another IP allowed")
	}
	if !allow(t, r, "POST", "/h", "2.2.2.2", "", map[string]string{"X-Key": "other"}).Allowed {
		t.Fatal("other key limited")
	}
	// No header: per IP, and 1.1.1.1's IP bucket is still full.
	if !allow(t, r, "POST", "/h", "1.1.1.1", "", nil).Allowed || allow(t, r, "POST", "/h", "1.1.1.1", "", nil).Allowed {
		t.Fatal("missing header did not fall back to the IP")
	}

	cookie := map[string]string{"Cookie": "sid=abc"}
	if !allow(t, r, "POST", "/c", "1.1.1.1", "", cookie).Allowed || allow(t, r, "POST", "/c", "3.3.3.3", "", cookie).Allowed {
		t.Fatal("cookie key not shared across IPs")
	}
	if !allow(t, r, "POST", "/j", "1.1.1.1", "alice", nil).Allowed || allow(t, r, "POST", "/j", "4.4.4.4", "alice", nil).Allowed {
		t.Fatal("jwt subject not shared across IPs")
	}
	if !allow(t, r, "POST", "/j", "4.4.4.4", "", nil).Allowed {
		t.Fatal("unverified request not keyed by IP")
	}

	for _, b := range r.rateRules["svc"][0].lim.Snapshot() {
		if b.IP == "secret" || len(b.IP) > 40 {
			t.Fatalf("bucket key %q", b.IP)
		}
	}
}

// TestAllowPath: longest prefix wins, a named method beats "*", counters are
// per client and per rule, and unmatched requests pass.
func TestAllowPath(t *testing.T) {
	r := &Registry{rateRules: buildRateRules(map[int]string{1: "* /api 100 100\nPOST /api/reset 1/h 1\n* /api/reset 100 100"},
		[]storage.Service{{ID: 1, Name: "svc"}})}
	defer stopRateRules(r.rateRules)

	match := func(method, path string) string {
		if x := r.MatchPath("svc", method, path); x != nil {
			return x.Text
		}
		return ""
	}
	req := httptest.NewRequest("POST", "/api/reset", nil)
	if rule := match("POST", "/api/reset"); rule != "POST /api/reset 1/h 1" {
		t.Fatalf("first: %q", rule)
	}
	x := r.MatchPath("svc", "POST", "/api/reset/x")
	if !x.Allow(req, "a", "").Allowed || x.Allow(req, "a", "").Allowed {
		t.Fatal("second request from a allowed")
	}
	if !x.Allow(req, "b", "").Allowed {
		t.Fatal("other client limited")
	}
	if rule := match("GET", "/api/reset"); rule != "* /api/reset 100 100" {
		t.Fatalf("GET: %q", rule)
	}
	if rule := match("POST", "/other"); rule != "" {
		t.Fatalf("unmatched: %q", rule)
	}
	if r.MatchPath("nope", "POST", "/api/reset") != nil {
		t.Fatal("unknown service matched")
	}
}

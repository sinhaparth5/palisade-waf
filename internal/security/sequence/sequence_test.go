package sequence

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		in, want, err string
	}{
		{in: "POST /checkout/confirm requires GET /cart within 10m", want: "POST /checkout/confirm requires GET /cart within 10m0s"},
		{in: "# c\n\npost /a/* REQUIRES * /b WITHIN 30s", want: "POST /a/* requires * /b within 30s"},
		{in: "POST /a requires GET /b", err: "want"},
		{in: "POST /a needs GET /b within 1m", err: "want"},
		{in: "PO1 /a requires GET /b within 1m", err: "method"},
		{in: "POST a requires GET /b within 1m", err: "path"},
		{in: "POST /a*b requires GET /b within 1m", err: "path"},
		{in: "POST /a requires GET /b within 0s", err: "within"},
		{in: "POST /a requires GET /b within 25h", err: "within"},
		{in: "POST /a requires GET /b within soon", err: "within"},
		{in: strings.Repeat("POST /a requires GET /b within 1m\n", 51), err: "at most"},
	} {
		rules, err := Parse(tc.in)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%q: err %v, want %q", tc.in, err, tc.err)
			}
			continue
		}
		if err != nil || len(rules) != 1 || rules[0].String() != tc.want {
			t.Errorf("%q: %v %v, want %q", tc.in, rules, err, tc.want)
		}
	}
}

func TestTracker(t *testing.T) {
	rules, err := Parse("POST /confirm requires GET /cart within 10m\nPOST /pay/* requires GET /cart* within 1m")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1e9, 0)
	later := t0.Add(time.Hour) // past every window since start
	for _, tc := range []struct {
		name    string
		done    []string // "METHOD /path" completed at done time
		doneAt  time.Time
		method  string
		path    string
		at      time.Time
		broken  string
		service int
	}{
		{name: "unrelated path", method: "POST", path: "/other", at: later},
		{name: "missing step", method: "POST", path: "/confirm", at: later, broken: "POST /confirm"},
		{name: "within window", done: []string{"GET /cart"}, doneAt: later, method: "POST", path: "/confirm", at: later.Add(9 * time.Minute)},
		{name: "window passed", done: []string{"GET /cart"}, doneAt: later, method: "POST", path: "/confirm", at: later.Add(11 * time.Minute), broken: "POST /confirm"},
		{name: "wrong method done", done: []string{"POST /cart"}, doneAt: later, method: "POST", path: "/confirm", at: later, broken: "POST /confirm"},
		{name: "exact path only", done: []string{"GET /cart/x"}, doneAt: later, method: "POST", path: "/confirm", at: later, broken: "POST /confirm"},
		{name: "prefix rule", done: []string{"GET /cart/x"}, doneAt: later, method: "POST", path: "/pay/card", at: later.Add(30 * time.Second)},
		{name: "other service", done: []string{"GET /cart"}, doneAt: later, method: "POST", path: "/confirm", at: later, broken: "POST /confirm", service: 2},
		{name: "fails open after start", method: "POST", path: "/confirm", at: t0.Add(5 * time.Minute)},
	} {
		tr := New(t0)
		for _, d := range tc.done {
			m, p, _ := strings.Cut(d, " ")
			tr.Done(1, rules, "c1", m, p, tc.doneAt)
		}
		r := tr.Check(max(tc.service, 1), rules, "c1", tc.method, tc.path, tc.at)
		got := ""
		if r != nil {
			got = r.Target.String()
		}
		if got != tc.broken {
			t.Errorf("%s: broken %q, want %q", tc.name, got, tc.broken)
		}
		if tc.broken == "" && len(tc.done) > 0 && tr.Check(1, rules, "c2", tc.method, tc.path, tc.at) == nil && tc.at.Sub(t0) >= time.Hour {
			t.Errorf("%s: another client passed on c1's step", tc.name)
		}
	}
}

func TestTrackerFull(t *testing.T) {
	rules, _ := Parse("POST /confirm requires GET /cart within 10m")
	t0 := time.Unix(1e9, 0)
	now := t0.Add(time.Hour)
	tr := New(t0)
	for i := range MaxPerService {
		tr.Done(1, rules, strconv.Itoa(i), "GET", "/cart", now)
	}
	if tr.Check(1, rules, "new", "POST", "/confirm", now) == nil {
		t.Fatal("full but not reset: an unknown client should break the rule")
	}
	tr.Done(1, rules, "one more", "GET", "/cart", now)
	if n := len(tr.svc[1].seen); n != 1 {
		t.Fatalf("after reset %d entries, want 1", n)
	}
	if tr.Check(1, rules, "forgotten", "POST", "/confirm", now.Add(time.Minute)) != nil {
		t.Error("a client forgotten by the reset should pass for one window")
	}
	if tr.Check(1, rules, "forgotten", "POST", "/confirm", now.Add(11*time.Minute)) == nil {
		t.Error("after the window a missing step should break the rule again")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("POST /checkout/confirm requires GET /cart within 10m")
	f.Add("* /a* requires * /b* within 1h\n# x")
	f.Fuzz(func(t *testing.T, s string) {
		rules, err := Parse(s)
		if err != nil {
			return
		}
		var b strings.Builder
		for _, r := range rules {
			if r.Within < time.Second || r.Within > maxWithin {
				t.Fatalf("within %v out of range", r.Within)
			}
			b.WriteString(r.String() + "\n")
		}
		again, err := Parse(b.String())
		if err != nil || len(again) != len(rules) {
			t.Fatalf("round trip %q: %v", b.String(), err)
		}
		for i := range rules {
			if again[i] != rules[i] {
				t.Fatalf("round trip changed %v to %v", rules[i], again[i])
			}
		}
	})
}

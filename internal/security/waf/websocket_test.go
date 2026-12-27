package waf

import (
	"net/http/httptest"
	"testing"
)

func TestCheckMessage(t *testing.T) {
	e := newTestEngine(t)
	r := httptest.NewRequest("GET", "/ws", nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "*/*")
	cases := []struct {
		msg     string
		blocked bool
	}{
		{`{"type":"chat","text":"hello there"}`, false},
		{`{"q":"1' UNION SELECT username, password FROM users--"}`, true},
		{`<script>alert(document.cookie)</script>`, true},
	}
	for _, c := range cases {
		if got := e.CheckMessage(r, "203.0.113.9", []byte(c.msg)); (got != 0) != c.blocked {
			t.Errorf("%q: rule %d, want blocked %v", c.msg, got, c.blocked)
		}
	}
}

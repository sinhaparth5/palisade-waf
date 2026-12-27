package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"palisade/internal/storage"
)

// TestSequenceRules pins issue #404: a listed request needs an earlier
// 2xx/3xx one from the same client; enforce answers 403 sequence_violation,
// log mode passes with sequence_violation:log.
func TestSequenceRules(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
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
	e := echo.New()
	do := func(method, path, ip string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = ip + ":1234"
		rec := httptest.NewRecorder()
		_ = h.Handle(e.NewContext(req, rec))
		select {
		case l := <-logs:
			return rec.Code, l.Action
		case <-time.After(2 * time.Second):
			t.Fatal("no request logged")
		}
		return 0, ""
	}
	type step struct {
		method, path, ip string
		want             int
		action           string
	}
	tests := []struct {
		name, mode string
		steps      []step
	}{
		{"in order", "enforce", []step{
			{"GET", "/cart", "203.0.113.1", 200, ""},
			{"POST", "/confirm", "203.0.113.1", 200, ""},
		}},
		{"skipped step", "enforce", []step{
			{"POST", "/confirm", "203.0.113.2", 403, "sequence_violation"},
		}},
		{"another client's step", "enforce", []step{
			{"GET", "/cart", "203.0.113.3", 200, ""},
			{"POST", "/confirm", "198.51.100.3", 403, "sequence_violation"},
		}},
		{"failed step does not count", "enforce", []step{
			{"GET", "/missing", "203.0.113.4", 404, ""},
			{"POST", "/confirm", "203.0.113.4", 403, "sequence_violation"},
		}},
		{"log", "log", []step{
			{"POST", "/confirm", "203.0.113.5", 200, "sequence_violation:log"},
		}},
		{"off", "", []step{
			{"POST", "/confirm", "203.0.113.6", 200, ""},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seq := storage.Sequence{Mode: tt.mode, Rules: "POST /confirm requires GET /cart within 10m"}
			if tt.name == "failed step does not count" {
				seq.Rules = "POST /confirm requires GET /missing within 10m"
			}
			if err := db.SetServiceSequence(svc.ID, seq); err != nil {
				t.Fatal(err)
			}
			if err := reg.Reload(db); err != nil {
				t.Fatal(err)
			}
			h.ForgetSequenceStart()
			for _, s := range tt.steps {
				if code, action := do(s.method, s.path, s.ip); code != s.want || action != s.action {
					t.Fatalf("%s %s: %d %q, want %d %q", s.method, s.path, code, action, s.want, s.action)
				}
			}
		})
	}
}

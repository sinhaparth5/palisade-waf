package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"palisade/internal/storage"

	"github.com/labstack/echo/v5"
)

// TestEndpointLearnFields (issue #398): a proxied request of a service
// learning endpoints reaches the log worker with its service id, the path
// with the service prefix stripped and its Content-Type; a service not
// learning sends none of them.
func TestEndpointLearnFields(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	if err := db.AddService("api", "", "/api", backend.URL, 0, 0); err != nil {
		t.Fatal(err)
	}
	got := make(chan storage.RequestLog, 10)
	db.SetEndpointFn(func(l storage.RequestLog) { got <- l })
	var api storage.Service
	for _, s := range reg.List() {
		if err := db.SetServiceBotMode(s.ID, "off"); err != nil {
			t.Fatal(err)
		}
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	for _, s := range reg.List() {
		if s.Name == "api" {
			api = s
		}
	}
	e := echo.New()
	do := func(path string) {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.9:1234"
		_ = h.Handle(e.NewContext(req, httptest.NewRecorder()))
	}

	do("/api/users/7")
	select {
	case l := <-got:
		t.Fatalf("learned while off: %+v", l)
	case <-time.After(200 * time.Millisecond):
	}

	if err := db.SetServiceAPILearn(api.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	do("/api/users/7")
	select {
	case l := <-got:
		if l.ServiceID != api.ID || l.APIPath != "/users/7" || l.ContentType != "application/json" || l.Path != "/api/users/7" || l.Status != http.StatusOK {
			t.Errorf("logged %+v", l)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nothing reached the endpoint hook")
	}
	do("/other")
	select {
	case l := <-got:
		t.Errorf("service not learning reached the hook: %+v", l)
	case <-time.After(200 * time.Millisecond):
	}
}

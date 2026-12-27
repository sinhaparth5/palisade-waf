package apidisc

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"palisade/internal/security/waf"
	"palisade/internal/storage"
)

func TestTemplate(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"/", "/", true},
		{"/api/v1/users", "/api/v1/users", true},
		{"/users/42", "/users/{id}", true},
		{"/users/42/orders/7/", "/users/{id}/orders/{id}/", true},
		{"/o/3f2b8c1e-1d2a-4c5b-9e8f-0a1b2c3d4e5f", "/o/{id}", true},
		{"/commit/a94a8fe5ccb19ba6", "/commit/{id}", true},
		{"/t/eyJhbGciOiJIUzI1NiJ9abc", "/t/{id}", true},
		{"/day/2024-01-31", "/day/{id}", true},
		{"/files/report final.pdf", "/files/{id}", true},
		{"/v1.2/status", "/v1.2/status", true},
		{"/api2/deadbeef", "/api2/deadbeef", true}, // all-letter hex is a word
		{"/abc123", "/abc123", true},
		{"/x/{id}", "", false},
		{"no-slash", "", false},
		{"/" + strings.Repeat("a/", 40), "", false},
		{"/" + strings.Repeat("a", 600), "", false},
	} {
		got, ok := Template(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Template(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

type fakeStore struct{ got []storage.APIEndpoint }

func (f *fakeStore) RecordAPIEndpoints(h []storage.APIEndpoint, _ int) ([]storage.APIEndpoint, error) {
	f.got = append(f.got, h...)
	return h, nil
}

func TestObserve(t *testing.T) {
	now := time.Now()
	e := func(method, path string, status int, mod func(*storage.RequestLog)) storage.RequestLog {
		r := storage.RequestLog{ServiceID: 1, AppName: "api", Method: method, APIPath: path, Status: status, Timestamp: now}
		if mod != nil {
			mod(&r)
		}
		return r
	}
	f := &fakeStore{}
	var news []string
	l := New(f, func(a storage.APIEndpoint) { news = append(news, a.Method+" "+a.Path) })
	for _, r := range []storage.RequestLog{
		e("GET", "/users/1", 200, nil),
		e("HEAD", "/users/2", 200, nil),
		e("GET", "/users/3", 304, nil),
		e("POST", "/users", 201, func(r *storage.RequestLog) { r.ContentType = "application/json; charset=utf-8" }),
		e("POST", "/users", 201, func(r *storage.RequestLog) { r.ContentType = "application/json" }),
		e("GET", "/missing", 404, nil),
		e("GET", "/admin", 200, func(r *storage.RequestLog) { r.Blocked = true }),
		e("OPTIONS", "/users", 204, nil),
		e("GET", "/other", 200, func(r *storage.RequestLog) { r.ServiceID = 0 }),
	} {
		l.Observe(r)
	}
	l.Flush()
	got := map[string]storage.APIEndpoint{}
	for _, a := range f.got {
		got[a.Method+" "+a.Path] = a
	}
	if len(got) != 2 || got["GET /users/{id}"].Hits != 3 || got["POST /users"].Hits != 2 {
		t.Fatalf("learned %+v", got)
	}
	if ct := got["POST /users"].ContentTypes; !reflect.DeepEqual(ct, []string{"application/json"}) {
		t.Errorf("content types %v", ct)
	}
	if len(news) != 2 {
		t.Errorf("onNew %v", news)
	}
	f.got = nil
	l.Flush()
	if len(f.got) != 0 {
		t.Errorf("second flush wrote %v", f.got)
	}
}

func TestOpenAPI(t *testing.T) {
	doc := OpenAPI("api (learned)", []storage.APIEndpoint{
		{Method: "GET", Path: "/users/{id}/orders/{id}"},
		{Method: "DELETE", Path: "/users/{id}/orders/{id}"},
		{Method: "POST", Path: "/users", ContentTypes: []string{"application/json"}},
	})
	if err := waf.ValidateOpenAPI(string(doc)); err != nil {
		t.Fatalf("draft does not load: %v\n%s", err, doc)
	}
	var d struct {
		Paths map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	item := d.Paths["/users/{id}/orders/{id2}"]
	if item == nil || item["get"] == nil || item["delete"] == nil || item["parameters"] == nil {
		t.Errorf("paths %s", doc)
	}
}

// FuzzTemplate: any path either is refused or keeps its segment count, with
// each segment kept or replaced by {id}.
func FuzzTemplate(f *testing.F) {
	for _, s := range []string{"/", "/users/42", "/a//b/", "/x y/%zz", "/" + strings.Repeat("a/", 40)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		got, ok := Template(path)
		if !ok {
			return
		}
		in, out := strings.Split(path, "/"), strings.Split(got, "/")
		if len(in) != len(out) {
			t.Fatalf("%q -> %q changed the segment count", path, got)
		}
		for i := range in {
			if out[i] != in[i] && out[i] != "{id}" {
				t.Fatalf("%q -> %q rewrote segment %q", path, got, in[i])
			}
		}
	})
}

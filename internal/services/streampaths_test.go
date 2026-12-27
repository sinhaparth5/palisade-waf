package services

import (
	"testing"

	"palisade/internal/storage"
)

// TestStreamPaths: "METHOD /prefix" lines, matched on method (or "*") and
// prefix; "/" alone and malformed lines are refused (issue #389).
func TestStreamPaths(t *testing.T) {
	r := &Registry{stream: buildStreamPaths([]storage.Service{
		{Name: "immich", StreamPaths: "# uploads\n\npost /api/assets*\nPUT /api/assets/metadata\n* /dav/"},
		{Name: "broken", StreamPaths: "POST"},
	})}
	for _, tc := range []struct {
		name, method, path string
		want               bool
	}{
		{"immich", "POST", "/api/assets", true},
		{"immich", "POST", "/api/assets/abc", true},
		{"immich", "PUT", "/api/assets/metadata", true},
		{"immich", "PUT", "/api/assets", false},
		{"immich", "PROPFIND", "/dav/x", true},
		{"immich", "POST", "/api/users", false},
		{"broken", "POST", "/x", false},
		{"other", "POST", "/api/assets", false},
	} {
		if got := r.StreamBody(tc.name, tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s %s = %v, want %v", tc.name, tc.method, tc.path, got, tc.want)
		}
	}
	for _, bad := range []string{"POST", "POST /a /b", "PO-ST /x", "POST x", "POST /a*b", "POST /", "* /*"} {
		if _, err := ParseStreamPaths(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

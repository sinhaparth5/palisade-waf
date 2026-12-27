package services

import (
	"fmt"
	"log"
	"strings"

	"palisade/internal/storage"
)

// maxStreamPaths caps a service's uninspected body paths; matching is a
// linear scan per request.
const maxStreamPaths = 50

// StreamPath is one request whose body skips WAF inspection (issue #389).
type StreamPath struct {
	Method string // upper case, "*" = any
	Prefix string
}

// ParseStreamPaths parses a service's uninspected body paths: one
// "METHOD /prefix" per line, METHOD an HTTP method or "*", the path a prefix
// of the service path (a trailing "*" is ignored). A matching request's body
// streams to the backend unread: no body rules, size limit, schema or
// malware scan, while the URL, headers and every earlier stage still apply.
// Blank lines and "#" comments are skipped.
func ParseStreamPaths(text string) ([]StreamPath, error) {
	var out []StreamPath
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("line %d: want \"METHOD /path\", e.g. \"POST /api/assets\"", i+1)
		}
		m := strings.ToUpper(f[0])
		if m != "*" && strings.Trim(m, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
			return nil, fmt.Errorf("line %d: method must be a word like POST, or *", i+1)
		}
		p := strings.TrimSuffix(f[1], "*")
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "*") || len(p) > 256 {
			return nil, fmt.Errorf("line %d: the path must start with / and may only end in *", i+1)
		}
		if p == "/" {
			return nil, fmt.Errorf("line %d: name the upload paths; \"/\" would skip body inspection for the whole service", i+1)
		}
		out = append(out, StreamPath{Method: m, Prefix: p})
	}
	if len(out) > maxStreamPaths {
		return nil, fmt.Errorf("at most %d uninspected paths", maxStreamPaths)
	}
	return out, nil
}

// buildStreamPaths parses each service's stored paths. The admin UI
// validates them on save; a stored row that no longer parses gets none.
func buildStreamPaths(list []storage.Service) map[string][]StreamPath {
	out := map[string][]StreamPath{}
	for _, s := range list {
		paths, err := ParseStreamPaths(s.StreamPaths)
		if err != nil {
			log.Printf("uninspected paths for service %q: %v", s.Name, err)
			continue
		}
		if len(paths) > 0 {
			out[s.Name] = paths
		}
	}
	return out
}

// StreamBody reports whether the service streams the body of a method and
// path (service prefix stripped) without inspection.
func (r *Registry) StreamBody(name, method, path string) bool {
	r.mu.RLock()
	paths := r.stream[name]
	r.mu.RUnlock()
	for _, p := range paths {
		if (p.Method == "*" || p.Method == method) && strings.HasPrefix(path, p.Prefix) {
			return true
		}
	}
	return false
}

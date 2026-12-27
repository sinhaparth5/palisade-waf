// Package apidisc learns a service's API endpoints from the requests its
// backend answered (issue #398) and writes them out as an OpenAPI draft.
// Only shapes are kept: the method, the path with id-like segments turned
// into {id}, and the request media types.
package apidisc

import (
	"context"
	"encoding/json"
	"log"
	"mime"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"palisade/internal/storage"
)

const (
	// MaxPerService caps the endpoints stored per service.
	MaxPerService = 500
	// maxPending caps distinct endpoints held between flushes.
	maxPending = 10000
	maxPathLen = 512
	maxSegs    = 32
	// FlushInterval is how often learned hits are written.
	FlushInterval = 30 * time.Second
)

var (
	uuidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexRe   = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	plainRe = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
)

// Template turns a request path into its endpoint shape, with id-like
// segments replaced by {id}. ok is false for a path not worth keeping (too
// long, too deep, or already holding braces).
func Template(path string) (string, bool) {
	if len(path) > maxPathLen || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "{}") {
		return "", false
	}
	segs := strings.Split(path[1:], "/")
	if len(segs) > maxSegs {
		return "", false
	}
	for i, s := range segs {
		if s != "" && idLike(s) {
			segs[i] = "{id}"
		}
	}
	return "/" + strings.Join(segs, "/"), true
}

// idLike reports whether a path segment looks like a value rather than a
// name: a number, UUID, hex string, long token, mostly digits (dates), or
// anything with characters a route name wouldn't use.
func idLike(s string) bool {
	if !plainRe.MatchString(s) || uuidRe.MatchString(s) {
		return true
	}
	digits, letters := 0, 0
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		}
	}
	switch {
	case digits == len(s):
		return true
	case digits > 0 && hexRe.MatchString(s):
		return true
	case len(s) >= 16 && digits > 0 && letters > 0:
		return true
	case len(s) >= 4 && digits*2 > len(s):
		return true
	}
	return false
}

// Store is where learned endpoints go.
type Store interface {
	RecordAPIEndpoints(hits []storage.APIEndpoint, limit int) ([]storage.APIEndpoint, error)
}

type key struct {
	svc          int
	method, path string
}

// Learner counts endpoints on the log worker and writes them in batches.
type Learner struct {
	store Store
	onNew func(storage.APIEndpoint)

	mu      sync.Mutex
	pending map[key]*storage.APIEndpoint
}

// New returns a Learner writing to store; onNew, if set, is called for each
// endpoint stored for the first time.
func New(store Store, onNew func(storage.APIEndpoint)) *Learner {
	return &Learner{store: store, onNew: onNew, pending: map[key]*storage.APIEndpoint{}}
}

// Observe counts one logged request. Only requests the backend answered
// with 2xx or 3xx count. Cheap: it runs on the log worker.
func (l *Learner) Observe(e storage.RequestLog) {
	if e.ServiceID == 0 || e.Blocked || e.Status < 200 || e.Status >= 400 {
		return
	}
	method := e.Method
	switch method {
	case "HEAD":
		method = "GET" // the OpenAPI check answers HEAD from GET
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return // OPTIONS (CORS) always passes; others aren't API calls
	}
	path, ok := Template(e.APIPath)
	if !ok {
		return
	}
	ct := ""
	if e.ContentType != "" {
		if mt, _, err := mime.ParseMediaType(e.ContentType); err == nil && len(mt) <= 100 {
			ct = mt
		}
	}
	k := key{e.ServiceID, method, path}
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.pending[k]
	if p == nil {
		if len(l.pending) >= maxPending {
			return
		}
		p = &storage.APIEndpoint{ServiceID: e.ServiceID, Method: method, Path: path, FirstSeen: e.Timestamp}
		l.pending[k] = p
	}
	p.AppName, p.LastSeen = e.AppName, e.Timestamp
	p.Hits++
	if ct != "" && len(p.ContentTypes) < storage.MaxEndpointTypes && !slices.Contains(p.ContentTypes, ct) {
		p.ContentTypes = append(p.ContentTypes, ct)
	}
}

// Flush writes what was counted since the last flush.
func (l *Learner) Flush() {
	l.mu.Lock()
	batch := make([]storage.APIEndpoint, 0, len(l.pending))
	for _, p := range l.pending {
		batch = append(batch, *p)
	}
	l.pending = map[key]*storage.APIEndpoint{}
	l.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	added, err := l.store.RecordAPIEndpoints(batch, MaxPerService)
	if err != nil {
		log.Printf("apidisc: store endpoints: %v", err)
		return
	}
	if l.onNew != nil {
		for _, a := range added {
			l.onNew(a)
		}
	}
}

// Run flushes every FlushInterval, and once more when ctx ends.
func (l *Learner) Run(ctx context.Context) {
	t := time.NewTicker(FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			l.Flush()
		case <-ctx.Done():
			l.Flush()
			return
		}
	}
}

// OpenAPI writes the endpoints as an OpenAPI 3.1 draft, for the service's
// OpenAPI check once someone has read it over. Each {id} gets its own name.
func OpenAPI(title string, eps []storage.APIEndpoint) []byte {
	type op struct {
		RequestBody any `json:"requestBody,omitempty"`
		Responses   any `json:"responses"`
	}
	paths := map[string]map[string]any{}
	for _, e := range eps {
		path, params := name(e.Path)
		item := paths[path]
		if item == nil {
			item = map[string]any{}
			if len(params) > 0 {
				ps := make([]any, len(params))
				for i, p := range params {
					ps[i] = map[string]any{"name": p, "in": "path", "required": true, "schema": map[string]string{"type": "string"}}
				}
				item["parameters"] = ps
			}
			paths[path] = item
		}
		o := op{Responses: map[string]any{"default": map[string]string{"description": "Learned from traffic"}}}
		if len(e.ContentTypes) > 0 {
			content := map[string]any{}
			for _, t := range e.ContentTypes {
				content[t] = map[string]any{}
			}
			o.RequestBody = map[string]any{"content": content}
		}
		item[strings.ToLower(e.Method)] = o
	}
	doc := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]string{"title": title, "version": "draft"},
		"paths":   paths,
	}
	b, _ := json.MarshalIndent(doc, "", "  ") // maps and strings: cannot fail
	return b
}

// name numbers the {id} segments of a template: {id}, {id2}, ...
func name(path string) (string, []string) {
	var params []string
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if s == "{id}" {
			p := "id"
			if len(params) > 0 {
				p += strconv.Itoa(len(params) + 1)
			}
			params = append(params, p)
			segs[i] = "{" + p + "}"
		}
	}
	return strings.Join(segs, "/"), params
}

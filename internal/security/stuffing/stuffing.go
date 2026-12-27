// Package stuffing counts failed logins per username and per service across
// every client IP (issue #400), so a credential stuffing run spread over
// many addresses shows up even when each one stays under the per-IP limit.
// Usernames are kept only as keyed hashes, in memory.
package stuffing

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"sync"
	"time"
)

// maxUsers bounds the usernames tracked per service. A full table drops
// stale entries first; past that new usernames go uncounted, though their
// failures still count toward the service-wide limit.
const maxUsers = 100_000

// Config is one service's limits. A limit of 0 turns that check off.
type Config struct {
	UserLimit, ServiceLimit int
	Window                  time.Duration
}

// Tracker is safe for concurrent use. It lives outside the service
// registry, so a reload keeps the counts.
type Tracker struct {
	mu   sync.Mutex
	key  []byte
	svcs map[int]*service
}

type service struct {
	users map[[32]byte]*counter
	all   counter
}

// counter keeps the newest failures in a ring of at most limit entries: the
// count in the window reached limit when the ring is full and its oldest
// entry is still inside the window.
type counter struct {
	ring  []time.Time
	next  int
	last  time.Time
	since time.Time // when the limit was reached; zero while under it
}

// New returns an empty Tracker with a random hashing key.
func New() *Tracker {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails (crypto/rand panics instead)
	return &Tracker{key: key, svcs: map[int]*service{}}
}

func (t *Tracker) hash(user string) [32]byte {
	m := hmac.New(sha256.New, t.key)
	m.Write([]byte(strings.ToLower(strings.TrimSpace(user))))
	var h [32]byte
	copy(h[:], m.Sum(nil))
	return h
}

// Fail records a failed login for user ("" = not found in the request).
func (t *Tracker) Fail(svc int, user string, c Config, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.svcs[svc]
	if s == nil {
		s = &service{users: map[[32]byte]*counter{}}
		t.svcs[svc] = s
	}
	s.all.add(now, c.ServiceLimit, c.Window)
	if user == "" || c.UserLimit <= 0 {
		return
	}
	h := t.hash(user)
	u := s.users[h]
	if u == nil {
		if len(s.users) >= maxUsers {
			for k, v := range s.users {
				if now.Sub(v.last) >= c.Window {
					delete(s.users, k)
				}
			}
			if len(s.users) >= maxUsers {
				return
			}
		}
		u = &counter{}
		s.users[h] = u
	}
	u.add(now, c.UserLimit, c.Window)
}

// Flagged returns when the username or the whole service went over its
// limit, the later of the two, and which one ("user" or "service"). A zero
// time means neither is over.
func (t *Tracker) Flagged(svc int, user string, c Config, now time.Time) (time.Time, string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.svcs[svc]
	if s == nil {
		return time.Time{}, ""
	}
	since, scope := s.all.flagged(now, c.ServiceLimit, c.Window), "service"
	if user != "" {
		if u := s.users[t.hash(user)]; u != nil {
			if us := u.flagged(now, c.UserLimit, c.Window); us.After(since) {
				since, scope = us, "user"
			}
		}
	}
	if since.IsZero() {
		return since, ""
	}
	return since, scope
}

func (c *counter) add(now time.Time, limit int, window time.Duration) {
	if limit <= 0 {
		return
	}
	if len(c.ring) > limit { // the limit was lowered
		*c = counter{}
	}
	if len(c.ring) < limit {
		c.ring = append(c.ring, now)
	} else {
		c.ring[c.next] = now
		c.next = (c.next + 1) % limit
	}
	c.last = now
	if c.since.IsZero() && c.over(now, limit, window) {
		c.since = now
	}
}

func (c *counter) over(now time.Time, limit int, window time.Duration) bool {
	return limit > 0 && len(c.ring) == limit && now.Sub(c.ring[c.next%limit]) < window
}

func (c *counter) flagged(now time.Time, limit int, window time.Duration) time.Time {
	if !c.over(now, limit, window) {
		c.since = time.Time{}
	} else if c.since.IsZero() { // the limit was raised to the count
		c.since = now
	}
	return c.since
}

// DefaultFields are the form/JSON keys read as the username when a service
// names none.
var DefaultFields = []string{"username", "user", "email", "login"}

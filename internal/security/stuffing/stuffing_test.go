package stuffing

import (
	"testing"
	"time"
)

func TestTracker(t *testing.T) {
	c := Config{UserLimit: 3, ServiceLimit: 5, Window: time.Minute}
	t0 := time.Unix(1_000_000, 0)
	tr := New()

	for i := range 2 {
		tr.Fail(1, "Alice", c, t0.Add(time.Duration(i)*time.Second))
	}
	if since, _ := tr.Flagged(1, "alice", c, t0.Add(2*time.Second)); !since.IsZero() {
		t.Fatal("flagged under the limit")
	}
	tr.Fail(1, " ALICE ", c, t0.Add(3*time.Second))
	since, scope := tr.Flagged(1, "alice", c, t0.Add(4*time.Second))
	if !since.Equal(t0.Add(3*time.Second)) || scope != "user" {
		t.Fatalf("got %v %q, want user since t0+3s", since, scope)
	}
	// Another failure doesn't move the start, or a solved pass would stop counting.
	tr.Fail(1, "alice", c, t0.Add(5*time.Second))
	if s, _ := tr.Flagged(1, "alice", c, t0.Add(6*time.Second)); !s.Equal(since) {
		t.Fatalf("since moved to %v", s)
	}
	if s, _ := tr.Flagged(1, "bob", c, t0.Add(6*time.Second)); !s.IsZero() {
		t.Fatal("another username flagged")
	}
	if s, _ := tr.Flagged(2, "alice", c, t0.Add(6*time.Second)); !s.IsZero() {
		t.Fatal("another service flagged")
	}
	// Ages out once the window passes the last 3 failures.
	if s, _ := tr.Flagged(1, "alice", c, t0.Add(66*time.Second)); !s.IsZero() {
		t.Fatal("still flagged after the window")
	}

	// Many usernames, one try each: only the service-wide limit sees it.
	tr2 := New()
	for i := range 5 {
		tr2.Fail(1, string(rune('a'+i)), c, t0)
	}
	if s, scope := tr2.Flagged(1, "zed", c, t0); s.IsZero() || scope != "service" {
		t.Fatalf("service limit not flagged: %v %q", s, scope)
	}
	// Limits of 0 are off.
	tr3 := New()
	off := Config{Window: time.Minute}
	for range 10 {
		tr3.Fail(1, "a", off, t0)
	}
	if s, _ := tr3.Flagged(1, "a", off, t0); !s.IsZero() {
		t.Fatal("flagged with limits off")
	}
}

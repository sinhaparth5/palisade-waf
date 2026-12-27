package mqtt

import (
	"fmt"
	"strings"
)

// Topic ACLs (issue #407): one "allow|deny pub|sub|all <filter>" per line,
// first match wins, no match denies. %c is the client id and %u the
// username in a filter.

// MaxRules caps one service's ACL.
const MaxRules = 200

// Rule is one ACL line.
type Rule struct {
	Allow    bool
	Pub, Sub bool
	Filter   string
}

// Client is who the placeholders stand for.
type Client struct{ ID, User string }

// ParseACL reads an ACL. Blank lines and # comments are skipped.
func ParseACL(text string) ([]Rule, error) {
	var out []Rule
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "# ") || line == "#" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("line %d: want allow|deny pub|sub|all <topic filter>", n+1)
		}
		var r Rule
		switch f[0] {
		case "allow":
			r.Allow = true
		case "deny":
		default:
			return nil, fmt.Errorf("line %d: %q is not allow or deny", n+1, f[0])
		}
		switch f[1] {
		case "pub":
			r.Pub = true
		case "sub":
			r.Sub = true
		case "all":
			r.Pub, r.Sub = true, true
		default:
			return nil, fmt.Errorf("line %d: %q is not pub, sub or all", n+1, f[1])
		}
		r.Filter = f[2]
		if !ValidFilter(strings.NewReplacer("%c", "c", "%u", "u").Replace(r.Filter)) {
			return nil, fmt.Errorf("line %d: %q is not a topic filter", n+1, r.Filter)
		}
		if out = append(out, r); len(out) > MaxRules {
			return nil, fmt.Errorf("at most %d rules", MaxRules)
		}
	}
	return out, nil
}

// expand fills in the placeholders. A value that is empty or holds a
// separator or wildcard would widen the filter, so the rule then matches
// nothing.
func expand(filter string, c Client) (string, bool) {
	for ph, v := range map[string]string{"%c": c.ID, "%u": c.User} {
		if !strings.Contains(filter, ph) {
			continue
		}
		if v == "" || strings.ContainsAny(v, "/+#") {
			return "", false
		}
		filter = strings.ReplaceAll(filter, ph, v)
	}
	return filter, true
}

// AllowPublish reports whether c may publish to topic.
func AllowPublish(rules []Rule, c Client, topic string) bool {
	for _, r := range rules {
		if !r.Pub {
			continue
		}
		if f, ok := expand(r.Filter, c); ok && Match(f, topic) {
			return r.Allow
		}
	}
	return false
}

// AllowSubscribe reports whether c may subscribe to filter: the first rule
// that is a deny overlapping it, or an allow covering all of it, decides.
// So "#" and "$SYS/#" pass only where a rule names them.
func AllowSubscribe(rules []Rule, c Client, filter string) bool {
	for _, r := range rules {
		if !r.Sub {
			continue
		}
		f, ok := expand(r.Filter, c)
		if !ok {
			continue
		}
		if !r.Allow && overlap(f, filter) {
			return false
		}
		if r.Allow && Covers(f, filter) {
			return true
		}
	}
	return false
}

// MatchAny reports whether any of the filters matches topic.
func MatchAny(filters []string, c Client, topic string) bool {
	for _, f := range filters {
		if f, ok := expand(f, c); ok && Match(f, topic) {
			return true
		}
	}
	return false
}

// Match reports whether filter matches topic. Wildcards in the first level
// never match a topic starting with '$'.
func Match(filter, topic string) bool { return Covers(filter, topic) }

// Covers reports whether every topic sub matches is matched by filter too.
func Covers(filter, sub string) bool {
	fl, sl := strings.Split(filter, "/"), strings.Split(sub, "/")
	for i, f := range fl {
		if i == 0 && (f == "#" || f == "+") && strings.HasPrefix(sl[0], "$") {
			return false
		}
		if f == "#" {
			return true
		}
		if i >= len(sl) || sl[i] == "#" || (f != "+" && f != sl[i]) || (f == "+" && sl[i] == "#") {
			return false
		}
	}
	return len(fl) == len(sl)
}

// overlap reports whether some topic matches both filters.
func overlap(a, b string) bool {
	al, bl := strings.Split(a, "/"), strings.Split(b, "/")
	for i := 0; ; i++ {
		if i == len(al) || i == len(bl) {
			// "a/#" also matches "a".
			return len(al) == len(bl) || (i < len(al) && al[i] == "#") || (i < len(bl) && bl[i] == "#")
		}
		x, y := al[i], bl[i]
		if i == 0 && (strings.HasPrefix(x, "$") && (y == "#" || y == "+") || strings.HasPrefix(y, "$") && (x == "#" || x == "+")) {
			return false
		}
		if x == "#" || y == "#" {
			return true
		}
		if x != "+" && y != "+" && x != y {
			return false
		}
	}
}

// Levels counts a topic's levels.
func Levels(t string) int { return strings.Count(t, "/") + 1 }

// Unshare strips a shared subscription's "$share/<group>/" prefix.
func Unshare(f string) string {
	if rest, ok := strings.CutPrefix(f, "$share/"); ok {
		if _, filter, ok := strings.Cut(rest, "/"); ok {
			return filter
		}
	}
	return f
}

// Glob matches s against a pattern where * is any run of characters.
func Glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

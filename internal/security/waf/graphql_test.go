package waf

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestGraphQLCost(t *testing.T) {
	cases := []struct {
		name, q                string
		depth, aliases, fields int
		intro                  bool
	}{
		{"shorthand", `{ me { name } }`, 2, 0, 2, false},
		{"named with vars", `query Q($id: ID! = "x", $f: In = {a: [1, {b: 2}]}) @live { user(id: $id) { posts(first: 10) { title } } }`, 3, 0, 3, false},
		{"aliases", `mutation { a: login(u: "a") { t } b: login(u: "b") { t } }`, 2, 2, 4, false},
		{"fragment adds depth", `query { a { ...F } } fragment F on T { b { c } }`, 3, 0, 3, false},
		{"inline fragment keeps level", `{ a { ... on T { b } ... @include(if: true) { c } } }`, 2, 0, 3, false},
		{"introspection via alias", `{ x: __schema { types { name } } }`, 3, 1, 3, true},
		{"introspection in fragment", `{ ...F } fragment F on Query { __type(name: "U") { name } }`, 2, 0, 2, true},
		{"typename is fine", `{ __typename }`, 1, 0, 1, false},
		{"comments and strings", "# { not a field\n{ a(s: \"} {\", b: \"\"\"x \\\"\"\" }\"\"\") { b } }", 2, 0, 2, false},
		{"dearest operation", `query A { a } query B { a { b { c } } }`, 3, 0, 3, false},
		{"fragment bomb saturates", `{ ...F1 } fragment F1 on T { ...F2 ...F2 } fragment F2 on T { ...F3 ...F3 } fragment F3 on T { a b }`, 1, 0, 8, false},
	}
	for _, tc := range cases {
		c, err := graphqlCost(tc.q)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if c.depth != tc.depth || c.aliases != tc.aliases || c.fields != tc.fields || c.introspection != tc.intro {
			t.Errorf("%s: got %+v", tc.name, c)
		}
	}
	for _, bad := range []string{
		``, `fragment F on T { a }`, `{ }`, `{ a `, `{ a(b: 1 }`, `{ ...Missing }`,
		`{ ...A } fragment A on T { ...B } fragment B on T { ...A }`, `{ a } fragment A on T { a } fragment A on T { b }`,
		`{ a: }`, `{ "s" }`, `{ a(s: "unterminated) }`, "{ a(s: \"line\nbreak\") }", `{ a . b }`, `query { a } }`,
		strings.Repeat("{ a ", gqlMaxNest+1) + strings.Repeat("}", gqlMaxNest+1),
	} {
		if _, err := graphqlCost(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestGraphQLGuard(t *testing.T) {
	g := &graphqlGuard{GraphQLConfig: GraphQLConfig{Path: "/graphql", MaxDepth: 3, MaxAliases: 1, MaxBatch: 2, MaxFields: 5}}
	js := func(q string) string { return `{"query":"` + q + `","variables":{}}` }
	cases := []struct {
		name, method, path, ctype, body string
		want                            int
	}{
		{"ok json", "POST", "/graphql", "application/json", js(`{ me { name } }`), 0},
		{"ok graphql body", "POST", "/graphql/", "application/graphql", `{ me { name } }`, 0},
		{"ok get", "GET", "/graphql?query=" + url.QueryEscape(`{ me }`), "", "", 0},
		{"persisted get", "GET", "/graphql?extensions=%7B%7D", "", "", 0},
		{"persisted post", "POST", "/graphql", "application/json", `{"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`, 0},
		{"preflight", "OPTIONS", "/graphql", "", "", 0},
		{"other path", "PUT", "/api", "text/plain", "x", 0},
		{"batch at limit", "POST", "/graphql", "application/json", `[` + js(`{ a }`) + `,` + js(`{ b }`) + `]`, 0},
		{"too deep", "POST", "/graphql", "application/json", js(`{ a { b { c { d } } } }`), 400},
		{"too many aliases", "POST", "/graphql", "application/json", js(`{ x: a y: a }`), 400},
		{"aliases summed over batch", "POST", "/graphql", "application/json", `[` + js(`{ x: a }`) + `,` + js(`{ y: a }`) + `]`, 400},
		{"too many fields", "POST", "/graphql", "application/json", js(`{ a b c d e f }`), 400},
		{"batch too big", "POST", "/graphql", "application/json", `[` + js(`{ a }`) + `,` + js(`{ a }`) + `,` + js(`{ a }`) + `]`, 400},
		{"introspection", "GET", "/graphql?query=" + url.QueryEscape(`{ __schema { types { name } } }`), "", "", 403},
		{"syntax error", "POST", "/graphql", "application/json", js(`{ a `), 400},
		{"no query", "POST", "/graphql", "application/json", `{"variables":{}}`, 400},
		{"empty batch", "POST", "/graphql", "application/json", `[]`, 400},
		{"get without query", "GET", "/graphql", "", "", 400},
		{"form body", "POST", "/graphql", "application/x-www-form-urlencoded", "query=%7Ba%7D", 415},
		{"no body", "POST", "/graphql", "application/json", "", 400},
		{"bad method", "PUT", "/graphql", "application/json", js(`{ a }`), 405},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(tc.method, "http://api.example.com"+tc.path, strings.NewReader(tc.body))
		if tc.ctype != "" {
			r.Header.Set("Content-Type", tc.ctype)
		}
		if got := g.check(r, r.URL.Path, []byte(tc.body), tc.body != "", true); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
	g.Introspection = true
	r := httptest.NewRequest("GET", "/graphql?query="+url.QueryEscape(`{ __type(name: "A") { name } }`), nil)
	if got := g.check(r, "/graphql", nil, false, true); got != 0 {
		t.Errorf("introspection allowed: %d", got)
	}
}

// TestGraphQLEngine: enforce blocks under graphql_violation, log mode tags
// the request and lets it through.
func TestGraphQLEngine(t *testing.T) {
	e := newTestEngine(t)
	q := "/graphql?query=" + url.QueryEscape(`{ __schema { types { name } } }`)
	for _, mode := range []string{"enforce", "log"} {
		e.SetGraphQL(GraphQLConfig{Mode: mode, Path: "/graphql/", MaxDepth: 10})
		res, err := e.CheckWithOptions(httptest.NewRequest("GET", q, nil), "203.0.113.9", CheckOptions{Path: "/graphql"})
		if err != nil {
			t.Fatal(err)
		}
		if mode == "enforce" && (!res.Blocked || res.Status != 403 || res.Action != "graphql_violation") ||
			mode == "log" && (res.Blocked || res.Action != "graphql_violation:log") {
			t.Fatalf("%s: %+v", mode, res)
		}
	}
	e.SetGraphQL(GraphQLConfig{Mode: "off", Path: "/graphql"})
	if e.graphql != nil {
		t.Fatal("off kept the guard")
	}
}

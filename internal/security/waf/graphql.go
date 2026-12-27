package waf

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// GraphQLConfig is a service's GraphQL guard (issue #397): cost limits on
// the operations sent to one GraphQL endpoint. A limit of 0 is no limit.
type GraphQLConfig struct {
	Mode          string // "off" | "log" | "enforce"
	Path          string // endpoint path after the service prefix is stripped, e.g. /graphql
	MaxDepth      int    // field nesting, fragments expanded
	MaxAliases    int    // aliases across the whole request
	MaxBatch      int    // operations in one JSON array body
	MaxFields     int    // fields across the whole request, fragments expanded
	Introspection bool   // allow __schema and __type
}

type graphqlGuard struct {
	GraphQLConfig
	enforce bool
}

// SetGraphQL attaches the GraphQL guard to the engine; mode "off" or an
// empty path removes it.
func (e *Engine) SetGraphQL(c GraphQLConfig) {
	if c.Mode != "log" && c.Mode != "enforce" || c.Path == "" {
		e.graphql = nil
		return
	}
	g := &graphqlGuard{GraphQLConfig: c, enforce: c.Mode == "enforce"}
	if g.Path = strings.TrimSuffix(c.Path, "/"); g.Path == "" {
		g.Path = "/"
	}
	e.graphql = g
}

// check returns 0 when r passes, or the status to reject it with. Requests
// to other paths always pass. A JSON or application/graphql body is held in
// full here: one over noFilesBodyLimit was already refused with 413.
func (g *graphqlGuard) check(r *http.Request, path string, body []byte, hadBody, buffered bool) int {
	if path != g.Path && path != g.Path+"/" {
		return 0
	}
	var queries []string
	switch r.Method {
	case http.MethodOptions:
		return 0 // CORS preflight
	case http.MethodGet:
		q := r.URL.Query()
		if !q.Has("query") {
			if q.Has("extensions") {
				return 0 // persisted query: the server runs only a hash it knows
			}
			return http.StatusBadRequest
		}
		queries = []string{q.Get("query")}
	case http.MethodPost:
		if !hadBody {
			return http.StatusBadRequest
		}
		if !buffered {
			return 0 // a stream path: the body is deliberately not read
		}
		switch mt := normalizedMediaType(r.Header.Get("Content-Type")); {
		case mt == "application/graphql":
			queries = []string{string(body)}
		case mt == "application/json" || strings.HasSuffix(mt, "+json"):
			var status int
			if queries, status = g.jsonQueries(body); status != 0 {
				return status
			}
		default:
			return http.StatusUnsupportedMediaType
		}
	default:
		return http.StatusMethodNotAllowed
	}

	var total gqlCost
	for _, q := range queries {
		c, err := graphqlCost(q)
		if err != nil {
			return http.StatusBadRequest
		}
		total.depth = max(total.depth, c.depth)
		total.aliases = satAdd(total.aliases, c.aliases)
		total.fields = satAdd(total.fields, c.fields)
		total.introspection = total.introspection || c.introspection
	}
	switch {
	case total.introspection && !g.Introspection:
		return http.StatusForbidden
	case over(total.depth, g.MaxDepth), over(total.aliases, g.MaxAliases), over(total.fields, g.MaxFields):
		return http.StatusBadRequest
	}
	return 0
}

func over(n, limit int) bool { return limit > 0 && n > limit }

// jsonQueries reads the query of each operation in a JSON body: one object,
// or a batch array of them. An operation without a query must be a
// persisted one and is skipped.
func (g *graphqlGuard) jsonQueries(body []byte) ([]string, int) {
	var raws []json.RawMessage
	if b := bytes.TrimSpace(body); len(b) > 0 && b[0] == '[' {
		if json.Unmarshal(b, &raws) != nil || len(raws) == 0 {
			return nil, http.StatusBadRequest
		}
		if over(len(raws), g.MaxBatch) {
			return nil, http.StatusBadRequest
		}
	} else {
		raws = []json.RawMessage{b}
	}
	var out []string
	for _, raw := range raws {
		var op struct {
			Query      *string         `json:"query"`
			Extensions json.RawMessage `json:"extensions"`
		}
		if json.Unmarshal(raw, &op) != nil {
			return nil, http.StatusBadRequest
		}
		if op.Query == nil || *op.Query == "" {
			if len(op.Extensions) == 0 {
				return nil, http.StatusBadRequest
			}
			continue
		}
		out = append(out, *op.Query)
	}
	return out, 0
}

// gqlCost is what one GraphQL document costs: the largest of its
// operations, with fragment spreads expanded.
type gqlCost struct {
	depth, aliases, fields int
	introspection          bool
}

const (
	gqlSat      = 1 << 30 // counts saturate here, so a fragment bomb can't overflow
	gqlMaxNest  = 512     // selection sets nested deeper are refused outright
	gqlMaxDepth = 1 << 20 // bound for depth through chained fragments
)

func satAdd(a, b int) int { return min(a+b, gqlSat) }

var errGraphQL = errors.New("graphql: syntax error")

// graphqlCost parses an executable GraphQL document just far enough to
// measure it: arguments, variables and directives are skipped, not checked.
// A document the server could not run (bad syntax, unknown or cyclic
// fragment, no operation) is an error.
func graphqlCost(src string) (gqlCost, error) {
	toks, err := gqlLex(src)
	if err != nil {
		return gqlCost{}, err
	}
	p := &gqlParser{t: toks, frags: map[string]*gqlDef{}}
	var ops []*gqlDef
	for p.i < len(p.t) {
		switch t := p.peek(); {
		case t.is('{'):
			d := &gqlDef{}
			if err := p.selectionSet(d, 1); err != nil {
				return gqlCost{}, err
			}
			ops = append(ops, d)
		case t.name("query"), t.name("mutation"), t.name("subscription"):
			p.i++
			if p.peek().kind == 'n' {
				p.i++
			}
			if p.peek().is('(') {
				if err := p.skipBalanced(); err != nil {
					return gqlCost{}, err
				}
			}
			d := &gqlDef{}
			if err := p.directives(); err != nil {
				return gqlCost{}, err
			}
			if err := p.selectionSet(d, 1); err != nil {
				return gqlCost{}, err
			}
			ops = append(ops, d)
		case t.name("fragment"):
			p.i++
			name := p.next()
			if name.kind != 'n' || name.s == "on" || !p.next().name("on") || p.next().kind != 'n' {
				return gqlCost{}, errGraphQL
			}
			if _, dup := p.frags[name.s]; dup {
				return gqlCost{}, errGraphQL
			}
			d := &gqlDef{}
			if err := p.directives(); err != nil {
				return gqlCost{}, err
			}
			if err := p.selectionSet(d, 1); err != nil {
				return gqlCost{}, err
			}
			p.frags[name.s] = d
		default:
			return gqlCost{}, errGraphQL
		}
	}
	if len(ops) == 0 {
		return gqlCost{}, errGraphQL
	}
	// Only one operation runs, picked by operationName: count the dearest.
	var out gqlCost
	memo := map[*gqlDef]*gqlCost{}
	for _, d := range ops {
		c, err := p.expand(d, memo, map[*gqlDef]bool{})
		if err != nil {
			return gqlCost{}, err
		}
		out.depth, out.aliases, out.fields = max(out.depth, c.depth), max(out.aliases, c.aliases), max(out.fields, c.fields)
		out.introspection = out.introspection || c.introspection
	}
	return out, nil
}

// gqlDef is one operation or fragment as written, before spreads expand.
type gqlDef struct {
	gqlCost
	spreads []gqlSpread
}

// gqlSpread is a ...Name at a selection set whose fields sit at base+1.
type gqlSpread struct {
	name string
	base int
}

// expand adds the cost of every fragment d spreads, recursively. Each
// fragment is costed once (memo), so a spread repeated at every level adds
// up arithmetically rather than being walked exponentially.
func (p *gqlParser) expand(d *gqlDef, memo map[*gqlDef]*gqlCost, visiting map[*gqlDef]bool) (*gqlCost, error) {
	if c, ok := memo[d]; ok {
		return c, nil
	}
	if visiting[d] {
		return nil, errGraphQL // fragment cycle: invalid GraphQL
	}
	visiting[d] = true
	c := d.gqlCost
	for _, s := range d.spreads {
		f, ok := p.frags[s.name]
		if !ok {
			return nil, errGraphQL
		}
		sub, err := p.expand(f, memo, visiting)
		if err != nil {
			return nil, err
		}
		c.depth = max(c.depth, min(s.base+sub.depth, gqlMaxDepth))
		c.aliases = satAdd(c.aliases, sub.aliases)
		c.fields = satAdd(c.fields, sub.fields)
		c.introspection = c.introspection || sub.introspection
	}
	visiting[d] = false
	memo[d] = &c
	return &c, nil
}

type gqlParser struct {
	t     []gqlTok
	i     int
	frags map[string]*gqlDef
}

func (p *gqlParser) peek() gqlTok {
	if p.i < len(p.t) {
		return p.t[p.i]
	}
	return gqlTok{}
}

func (p *gqlParser) next() gqlTok {
	t := p.peek()
	p.i++
	return t
}

// selectionSet reads { ... } whose fields are at level.
func (p *gqlParser) selectionSet(d *gqlDef, level int) error {
	if level > gqlMaxNest || !p.next().is('{') {
		return errGraphQL
	}
	empty := true
	for !p.peek().is('}') {
		empty = false
		switch t := p.next(); {
		case t.kind == 0:
			return errGraphQL
		case t.is('.'): // "..."
			if n := p.peek(); n.kind == 'n' && n.s != "on" {
				p.i++
				d.spreads = append(d.spreads, gqlSpread{n.s, level - 1})
				if err := p.directives(); err != nil {
					return err
				}
				continue
			}
			if p.peek().name("on") {
				p.i++
				if p.next().kind != 'n' {
					return errGraphQL
				}
			}
			if err := p.directives(); err != nil {
				return err
			}
			if err := p.selectionSet(d, level); err != nil { // inline fragment: same level
				return err
			}
		case t.kind == 'n':
			name := t.s
			if p.peek().is(':') {
				p.i++
				d.aliases = satAdd(d.aliases, 1)
				if n := p.next(); n.kind == 'n' {
					name = n.s
				} else {
					return errGraphQL
				}
			}
			d.fields = satAdd(d.fields, 1)
			d.depth = max(d.depth, level)
			d.introspection = d.introspection || name == "__schema" || name == "__type"
			if p.peek().is('(') {
				if err := p.skipBalanced(); err != nil {
					return err
				}
			}
			if err := p.directives(); err != nil {
				return err
			}
			if p.peek().is('{') {
				if err := p.selectionSet(d, level+1); err != nil {
					return err
				}
			}
		default:
			return errGraphQL
		}
	}
	p.i++ // }
	if empty {
		return errGraphQL
	}
	return nil
}

func (p *gqlParser) directives() error {
	for p.peek().is('@') {
		p.i++
		if p.next().kind != 'n' {
			return errGraphQL
		}
		if p.peek().is('(') {
			if err := p.skipBalanced(); err != nil {
				return err
			}
		}
	}
	return nil
}

// skipBalanced skips an argument or variable list, which starts at "(" and
// may hold nested lists and objects.
func (p *gqlParser) skipBalanced() error {
	depth := 0
	for {
		t := p.next()
		switch {
		case t.kind == 0:
			return errGraphQL
		case t.is('('), t.is('['), t.is('{'):
			depth++
		case t.is(')'), t.is(']'), t.is('}'):
			depth--
		}
		if depth <= 0 {
			if depth < 0 {
				return errGraphQL
			}
			return nil
		}
	}
}

// gqlTok is a lexical token: kind 'n' name, 'p' punctuator (s is one byte,
// "." for "..."), 'v' string or number; 0 past the end.
type gqlTok struct {
	kind byte
	s    string
}

func (t gqlTok) is(c byte) bool     { return t.kind == 'p' && t.s[0] == c }
func (t gqlTok) name(s string) bool { return t.kind == 'n' && t.s == s }
func gqlNameStart(c byte) bool      { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' }
func gqlNameByte(c byte) bool       { return gqlNameStart(c) || c >= '0' && c <= '9' }
func gqlNumberByte(c byte) bool     { return gqlNameByte(c) || c == '.' || c == '+' || c == '-' }
func gqlPunct(c byte) bool          { return strings.IndexByte("!$&():=@[]{}|", c) >= 0 }
func gqlIgnored(c byte) bool        { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' }

// gqlLex splits src into tokens; comments, commas and white space are
// dropped. Strings and numbers are not decoded, only delimited.
func gqlLex(src string) ([]gqlTok, error) {
	var out []gqlTok
	src = strings.TrimPrefix(src, "\ufeff")
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case gqlIgnored(c):
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' && src[i] != '\r' {
				i++
			}
		case strings.HasPrefix(src[i:], "..."):
			out = append(out, gqlTok{'p', "."})
			i += 3
		case gqlPunct(c):
			out = append(out, gqlTok{'p', src[i : i+1]})
			i++
		case gqlNameStart(c):
			j := i + 1
			for j < len(src) && gqlNameByte(src[j]) {
				j++
			}
			out = append(out, gqlTok{'n', src[i:j]})
			i = j
		case c == '-' || c >= '0' && c <= '9':
			j := i + 1
			for j < len(src) && gqlNumberByte(src[j]) {
				j++
			}
			out = append(out, gqlTok{'v', ""})
			i = j
		case strings.HasPrefix(src[i:], `"""`):
			j := i + 3
			for {
				k := strings.Index(src[j:], `"""`)
				if k < 0 {
					return nil, errGraphQL
				}
				j += k
				if j > 0 && src[j-1] == '\\' { // \""" is an escaped quote run
					j += 3
					continue
				}
				break
			}
			out = append(out, gqlTok{'v', ""})
			i = j + 3
		case c == '"':
			j := i + 1
			for ; j < len(src) && src[j] != '"'; j++ {
				if src[j] == '\n' || src[j] == '\r' {
					return nil, errGraphQL
				}
				if src[j] == '\\' {
					j++
				}
			}
			if j >= len(src) {
				return nil, errGraphQL
			}
			out = append(out, gqlTok{'v', ""})
			i = j + 1
		default:
			return nil, errGraphQL
		}
	}
	return out, nil
}

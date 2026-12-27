package waf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"palisade/internal/config"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/kaptinlin/jsonschema"
)

// ErrBodyRead wraps a failure reading the client's request body: a client
// that went away mid-upload or sent a malformed body, not a WAF fault.
var ErrBodyRead = errors.New("waf: reading request body")

// ErrBodyTimeout is a body the client sent too slowly to buffer for
// inspection (issue #272). The handler answers 408 and closes the connection.
var ErrBodyTimeout = errors.New("waf: request body too slow")

// A buffered body must arrive within bodyGrace plus its size at bodyMinRate
// (128 KiB: 18s, a full 12.5 MiB multipart: about 13 minutes).
var (
	bodyGrace          = 10 * time.Second
	bodyMinRate  int64 = 16 << 10 // bytes per second
	bodyTimeouts atomic.Uint64
)

// BodyTimeouts counts requests refused with ErrBodyTimeout.
func BodyTimeouts() uint64 { return bodyTimeouts.Load() }

type Engine struct {
	waf     coraza.WAF
	enabled bool
	cache   *verdictCache // nil when enabled == false

	// schema and schemaEnforce back per-service JSON request-body validation
	// (issue #75) — see SetRequestSchema.
	schema        *jsonschema.Schema
	schemaEnforce bool

	openapi *apiSpec      // per-service OpenAPI positive model (issue #190) — see SetOpenAPI
	mcp     *mcpGuard     // per-service MCP endpoint guard (issue #234) — see SetMCP
	graphql *graphqlGuard // per-service GraphQL guard (issue #397) — see SetGraphQL
}

type Result struct {
	Blocked bool
	Status  int
	RuleID  int
	Action  string
	// Matched lists the rules that matched before the one that blocked:
	// for CRS's 949110 (anomaly score exceeded) these are the rules whose
	// scores added up to it (issue #390). Nil when nothing else matched.
	Matched []Matched
}

// Matched is one rule that matched on the way to a block: its id, the
// variable it matched (ARGS:name, REQUEST_HEADERS:Content-Type) and its msg.
// Never the matched value: it can be a password or any other request secret.
type Matched struct {
	ID  int    `json:"id"`
	Var string `json:"var"`
	Msg string `json:"msg,omitempty"`
}

// maxMatched caps Result.Matched, so a request built to match every rule
// can't make its log row arbitrarily large.
const maxMatched = 16

// matched collects the rules with a msg that matched in tx, other than the
// one that blocked (blockID). Rules without a msg are CRS setup, flow and
// paranoia-level gates, which say nothing about why a request was refused.
func matched(tx types.Transaction, blockID int) []Matched {
	var out []Matched
	for _, mr := range tx.MatchedRules() {
		id := mr.Rule().ID()
		if id == blockID || mr.Message() == "" {
			continue
		}
		v := ""
		if md := mr.MatchedDatas(); len(md) > 0 {
			v = md[0].Variable().Name()
			if k := md[0].Key(); k != "" {
				v += ":" + k
			}
		}
		out = append(out, Matched{ID: id, Var: truncate(v, 128), Msg: truncate(mr.Message(), 160)})
		if len(out) == maxMatched {
			break
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// blocked is the Result for an interruption of tx.
func blocked(tx types.Transaction, it *types.Interruption) *Result {
	return &Result{Blocked: true, Status: it.Status, RuleID: it.RuleID, Action: it.Action, Matched: matched(tx, it.RuleID)}
}

// CheckOptions contains request-scoped inspection policy selected after the
// proxy has matched a service. The default zero value preserves the normal
// WAF policy.
type CheckOptions struct {
	// AllowLargeJavaScriptUploads treats JavaScript media types as file
	// payloads: their bodies stream to the backend without deep inspection.
	// Header-phase WAF checks still run. This is deliberately opt-in because
	// an application that executes or parses the uploaded source may prefer
	// the normal 128 KiB inspected-body limit.
	AllowLargeJavaScriptUploads bool

	// Path is the request path as the backend sees it (service prefix
	// stripped), for OpenAPI route matching. Empty means r.URL.Path.
	Path string

	// SetReadDeadline, when set, bounds how long the client may take to send
	// a body that is buffered for inspection (http.ResponseController's
	// method). Bodies that stream uninspected never get a deadline.
	SetReadDeadline func(time.Time) error

	// MultipartLimit is the service's multipart body limit in bytes (issue
	// #319). Zero means requestBodyLimit; it is capped at MaxMultipartLimit.
	MultipartLimit int64

	// StreamBody streams the body to the backend unread, whatever its type
	// or size (issue #389): an admin's opt-in for upload paths, set from the
	// service's uninspected paths. Header-phase rules still run.
	StreamBody bool
}

// Buffered is r.Body after Check held the whole body in memory, so a stage
// after the WAF (the malware scan, issue #340) can read it without a copy.
type Buffered struct {
	*bytes.Reader
	body []byte
}

// Bytes returns the whole body, however much of the reader was consumed.
func (b *Buffered) Bytes() []byte { return b.body }

// Close is a no-op; the socket's body was already read to the end.
func (*Buffered) Close() error { return nil }

// requestBodyLimit is the SecRequestBodyLimit value passed to Coraza and the
// most Check ever buffers of a *multipart* request body in memory (13107200 =
// the coraza.conf-recommended default, ~12.5 MiB). Multipart is the one shape
// that can carry a large body cheaply: Coraza's multipart processor routes
// file parts to FILES/FILES_TMP_NAMES rather than ARGS, so CRS's argument
// rules never scan the payload — a 3.5 MiB upload measures at ~28ms.
const requestBodyLimit = 13107200

// MaxMultipartLimit caps a service's raised multipart limit (issue #319).
// Check holds the whole body in memory, so concurrent uploads at the cap cost
// that much RAM each. It is also Coraza's SecRequestBodyLimit: Check enforces
// the per-service limit itself, before Coraza sees the body.
// ponytail: whole body in RAM; spool to disk if services need GB uploads.
const MaxMultipartLimit = 256 << 20

// noFilesBodyLimit is the same idea for every other inspectable body — the
// limit ModSecurity spells SecRequestBodyNoFilesLimit, and the reason that
// directive exists: a body with no file parts is parsed into ARGS in full, and
// CRS then runs ~200 rules over every one of them.
//
// It has to be enforced here because Coraza does not implement the directive.
// It parses SecRequestBodyNoFilesLimit and then ignores it (see the TODO at
// internal/corazawaf/waf.go referencing corazawaf/coraza#896), which is why
// coraza.conf-recommended ships the line commented out with a note saying so.
// This package used to set it anyway, which read like a 128 KiB cap was in
// force when the only limit that ever applied was the 12.5 MiB one above.
//
// The cost this bounds is not theoretical: measured against CRS 4, a
// non-multipart body costs roughly 2.8s and 800 MiB of allocations at 128 KiB,
// 30s and 6.4 GiB at 1 MiB, and 52s and 4.4 GiB at 3.5 MiB. The curve is
// superlinear and it does not care whether the bytes are an attack or a
// holiday photo.
const noFilesBodyLimit = 131072

// bodyReplay lets the proxy forward a body Check only partially buffered:
// it replays the inspected head from memory, then streams the unread
// remainder straight from the original request body.
type bodyReplay struct {
	io.Reader
	io.Closer
}

// New builds a WAF engine with the OWASP CRS loaded.
// disabledRuleIDs lists CRS rule IDs to suppress via SecRuleRemoveById — used
// to handle false positives without editing config files or restarting.
func New(cfg config.WAFConfig, disabledRuleIDs []int) (*Engine, error) {
	return NewWithDirectives(cfg, disabledRuleIDs, "")
}

// ArgsLimitRuleID refuses a request with more arguments than Coraza's
// SecArgumentsLimit (1000 per collection). Coraza stops collecting at the
// limit, so without this a payload placed after 1000 harmless JSON values or
// form fields was never inspected (issue #292). It runs ahead of CRS, so an
// oversized body is refused before the rules run over it; a rule exception
// for this id lets such requests through again, with the tail uninspected.
const ArgsLimitRuleID = 2100000

// rxPreFilter skips an @rx regex when the value lacks a literal the pattern
// requires or is shorter than any match (issue #292: about a third off a
// large JSON body). It must precede the rules, since it applies as each one
// compiles. Coraza calls it experimental; TestRxPreFilterSameMatches checks
// that CRS matches the same rules with it. A var so that test can turn it off.
var rxPreFilter = "SecRxPreFilter On\n"

var argsLimitRule = fmt.Sprintf(`SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" \
    "id:%d,phase:2,t:none,deny,status:400,log,severity:'WARNING',msg:'Too many arguments to inspect'"
`, ArgsLimitRuleID)

// allowedMethodsRule widens CRS's GET/HEAD/POST/OPTIONS default (issue #373):
// rule 911100 scores 5, the blocking threshold, so PUT, PATCH, DELETE and
// WebDAV were blocked on their own. These are CRS's own REST and WebDAV
// suggestions plus REPORT/SEARCH (CalDAV, CardDAV). It must sit between the
// setup and rule includes, since 901160 sets the default only when unset.
// TRACE, CONNECT and the like stay blocked; a service narrows its methods
// with the request policy (issue #282).
const allowedMethodsRule = `SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE CHECKOUT COPY LOCK MERGE MKACTIVITY MKCOL MOVE PROPFIND PROPPATCH UNLOCK REPORT SEARCH'"`

// webdavBodyRules lets ordinary WebDAV, CalDAV and CardDAV bodies through
// (issue #375). Like allowedMethodsRule, both rules sit between the CRS
// setup and rule includes.
//
// 900220 widens CRS's content-type allow-list (920420 scores 5 on its own) on
// the methods that upload or query files: Nextcloud's desktop client PUTs
// application/octet-stream, CalDAV/CardDAV clients PUT text/calendar and
// text/vcard, and the Nextcloud web UI sends PROPFIND/REPORT XML as
// text/plain. POST keeps the CRS list.
//
// 900221 parses a text/* body other than text/xml (XML via 200000) on those
// methods as RAW. Without it CRS 901340 forces the body variable and Coraza
// falls back to URLENCODED, so "<?xml version" became an argument name
// (941100, 941130) and iCalendar's CRLFs tripped 921150. RAW keeps the body in
// REQUEST_BODY only. POST keeps the form fallback, so a text/plain post is
// still inspected as ARGS.
const webdavBodyRules = `SecRule REQUEST_METHOD "@rx ^(?:PUT|PROPFIND|PROPPATCH|REPORT|SEARCH|LOCK)$" "id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/octet-stream| |text/plain| |text/calendar| |text/vcard|'"
SecRule REQUEST_METHOD "@rx ^(?:PUT|PROPFIND|PROPPATCH|REPORT|SEARCH|LOCK)$" "id:900221,phase:1,pass,t:none,nolog,chain"
    SecRule REQUEST_HEADERS:Content-Type "@rx ^\s*text/" "t:none,t:lowercase,chain"
    SecRule REQUEST_HEADERS:Content-Type "!@rx ^\s*text/xml\b" "t:none,t:lowercase,ctl:requestBodyProcessor=RAW"`

// davFilesRule turns off 930130 (restricted file names: .git/, .env,
// .htaccess, .vscode, ...) under Nextcloud's and ownCloud's DAV trees (issue
// #377). There those names are synced user files kept outside the web root,
// and a 403 on one fails the client's whole directory listing. The prefix
// before /remote.php or /public.php may hold no dot, so a dotfile can't sit
// in front of the DAV tree; traversal is still 930100/930110's. Other WebDAV
// servers get a per-service rule exception for 930130.
//
// 900223 turns off 920420 (content type not allowed) for PUT under the same
// trees (issue #396): a file store takes any file, and clients send its real
// type (image/jpeg, application/pdf, text/html). 920420 runs in phase 1, so
// this has to load before CRS rather than as a custom rule. The body is
// still inspected or streamed by its type like any other.
const davFilesRule = `SecRule REQUEST_FILENAME "@rx ^[^.]*/(?:remote|public)\.php/(?:web)?dav/" "id:900222,phase:1,pass,t:none,nolog,ctl:ruleRemoveById=930130"
SecRule REQUEST_METHOD "@streq PUT" "id:900223,phase:1,pass,t:none,nolog,chain"
    SecRule REQUEST_FILENAME "@rx ^[^.]*/(?:remote|public)\.php/(?:web)?dav/" "t:none,ctl:ruleRemoveById=920420"`

// NewWithDirectives is New plus extra directives loaded last, after CRS and
// any rules dir — the WAF Rules dry-run (issue #8) uses it to compile a
// candidate rule snippet into a throwaway engine that never sees live traffic.
func NewWithDirectives(cfg config.WAFConfig, disabledRuleIDs []int, extra string) (*Engine, error) {
	if !cfg.Enabled {
		return &Engine{enabled: false}, nil
	}

	// Base directives + OWASP CRS (vendored in crs/, see crs.go).
	//
	// Our own overrides must come AFTER the includes: @coraza.conf-recommended
	// sets "SecRuleEngine DetectionOnly" (and "SecResponseBodyAccess On") as a
	// safe-by-default, and directives apply in the order they're parsed, so
	// anything we set before the includes gets silently clobbered back to
	// those defaults — every rule still matches and scores, but nothing is
	// ever actually blocked.
	//
	// Virtual patches go first: their deny fires on its own rule id before
	// CRS scoring, and SecRuleRemoveById below can still switch one off.
	directives := rxPreFilter + vpatchDirectives() + argsLimitRule + fmt.Sprintf(`
Include @coraza.conf-recommended
Include @crs-setup.conf.example
%s
%s
%s
Include @owasp_crs/*.conf
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit %d
SecRequestBodyLimitAction Reject
SecDebugLogLevel 0
`, allowedMethodsRule, webdavBodyRules, davFilesRule, MaxMultipartLimit) + responseDirectives
	if len(disabledRuleIDs) > 0 {
		ids := make([]string, len(disabledRuleIDs))
		for i, id := range disabledRuleIDs {
			ids[i] = strconv.Itoa(id)
		}
		directives += "SecRuleRemoveById " + strings.Join(ids, " ") + "\n"
	}

	wafCfg := coraza.NewWAFConfig().
		WithRootFS(crsFS).
		WithDirectives(directives)

	// Load any extra custom rules on top of CRS.
	if cfg.RulesDir != "" {
		wafCfg = wafCfg.WithDirectives(fmt.Sprintf(`Include "%s/*.conf"`, cfg.RulesDir))
	}
	if strings.TrimSpace(extra) != "" {
		wafCfg = wafCfg.WithDirectives(extra)
	}

	w, err := coraza.NewWAF(wafCfg)
	if err != nil {
		return nil, fmt.Errorf("coraza init: %w", err)
	}

	return &Engine{waf: w, enabled: true, cache: newVerdictCache(verdictCacheTTL, verdictCacheCapacity)}, nil
}

// ValidateSchema compiles schemaJSON without attaching it to any engine.
// Save handlers (Settings/API) call this before persisting a service's
// schema so a malformed document is rejected at save time with a clear
// error, rather than discovered later when a WAF reload silently drops it.
func ValidateSchema(schemaJSON string) error {
	_, err := jsonschema.NewCompiler().Compile([]byte(schemaJSON))
	return err
}

// SetRequestSchema compiles schemaJSON and attaches it to the engine so
// CheckWithOptions validates JSON request bodies against it (issue #75).
// mode "enforce" rejects a mismatching body with 400; any other value
// (including "log") never blocks — a violation is only recorded via the
// logged Action, mirroring CRS's own SecRuleEngine DetectionOnly-by-default
// posture for a check this new and heuristic. An empty schemaJSON or mode
// "off" clears any previously attached schema.
//
// Called once per engine build (internal/app's buildWAFAll, on every SIGHUP and
// WAF Rules/Services save), never per request — compiling isn't free, and a
// per-service engine is already rebuilt on every relevant save.
func (e *Engine) SetRequestSchema(schemaJSON, mode string) error {
	if schemaJSON == "" || mode == "off" {
		e.schema = nil
		e.schemaEnforce = false
		return nil
	}
	compiled, err := jsonschema.NewCompiler().Compile([]byte(schemaJSON))
	if err != nil {
		return fmt.Errorf("compile request schema: %w", err)
	}
	e.schema = compiled
	e.schemaEnforce = mode == "enforce"
	return nil
}

// bodyInspection says what Check should do with a request body of a given
// content type.
type bodyInspection int

const (
	// inspectSkip streams the body straight to the backend, uninspected.
	inspectSkip bodyInspection = iota
	// inspectNoFiles buffers and inspects up to noFilesBodyLimit.
	inspectNoFiles
	// inspectFiles buffers and inspects up to requestBodyLimit.
	inspectFiles
)

// inspectionFor decides, from the declared Content-Type alone, whether a body
// is worth handing to the rule engine.
//
// The reason this gate has to exist is a collaboration between Coraza and CRS
// that nobody chose. Coraza infers a body processor for exactly two content
// types — x-www-form-urlencoded and multipart/form-data — and leaves it unset
// for everything else. CRS rule 901340 then matches "processor is not
// URLENCODED|MULTIPART|XML|JSON" and fires ctl:forceRequestBodyVariable=On,
// and Coraza's response to that flag is to default the processor to
// URLENCODED. So a PDF, a video, or an S3 PUT payload gets parsed as an HTML
// form: 3.5 MiB of binary contains an "&" roughly every 256 bytes, which is
// ~14,000 junk ARGS entries for CRS to scan, each transformation of each one
// cached as a full string copy for the length of the phase. That is where the
// minute of latency and the 2 GB of resident memory came from.
//
// Skipping those bodies is a real trade, not a free win: a client that
// declares application/octet-stream on a payload the backend then parses as a
// form has evaded body inspection. Two things bound it. CRS 920420 already
// flags content types outside its allow-list at PL1, so the declaration is not
// free; and the alternative — inspecting the bytes — does not work either,
// since binary data scores 830 against CRS's XSS/SQLi/RCE detectors and is
// refused outright. The status quo was not "these uploads are inspected", it
// was "these uploads take a minute and are then rejected as an attack".
//
// An absent Content-Type is inspected, deliberately: otherwise omitting the
// header would be the bypass.
func normalizedMediaType(contentType string) string {
	mediaType := contentType
	if i := strings.IndexByte(mediaType, ';'); i >= 0 {
		mediaType = mediaType[:i]
	}
	return strings.ToLower(strings.TrimSpace(mediaType))
}

// isJSONMediaType matches inspectionFor's own "+json" grouping — a schema is
// meaningless against a body that was never even a JSON document.
func isJSONMediaType(mediaType string) bool {
	mt := normalizedMediaType(mediaType)
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

func isJavaScriptMediaType(mediaType string) bool {
	switch normalizedMediaType(mediaType) {
	case "application/javascript", "application/ecmascript", "application/x-javascript",
		"text/javascript", "text/ecmascript":
		return true
	default:
		return false
	}
}

func inspectionFor(contentType string) bodyInspection {
	mediaType := normalizedMediaType(contentType)

	switch {
	case strings.HasPrefix(mediaType, "multipart/"):
		return inspectFiles
	case mediaType == "":
		return inspectNoFiles
	case strings.HasPrefix(mediaType, "text/"):
		return inspectNoFiles
	case strings.HasSuffix(mediaType, "+json"), strings.HasSuffix(mediaType, "+xml"):
		return inspectNoFiles
	case mediaType == "application/x-www-form-urlencoded",
		mediaType == "application/json",
		mediaType == "application/xml",
		mediaType == "application/graphql",
		mediaType == "application/javascript",
		mediaType == "application/ecmascript":
		return inspectNoFiles
	default:
		return inspectSkip
	}
}

// ErrBusy means every body-inspection slot stayed taken for inspectWait: the
// handler answers 503 with Retry-After rather than queue without bound.
var ErrBusy = errors.New("waf: body inspection at capacity")

// Inspecting a large body is CPU-bound and allocates far more than the body
// itself (BENCHMARKS.md: ~400 ms and ~150 MiB for 64 KiB of JSON), so only as
// many as there are CPUs run at once, across all engines (#261). Bodies up to
// heavyBody cost about as much as a bodiless request and are not counted, so
// a flood of large bodies can't shed ordinary form posts.
const heavyBody = 8 << 10

var (
	inspectWait  = 2 * time.Second // var so tests can shorten it
	inspectSlots = make(chan struct{}, max(2, runtime.GOMAXPROCS(0)))
	inspectShed  atomic.Uint64
)

// InspectionsInFlight is the number of large-body inspections running now.
func InspectionsInFlight() int { return len(inspectSlots) }

// InspectionsShed counts requests refused with ErrBusy.
func InspectionsShed() uint64 { return inspectShed.Load() }

// acquireInspect takes a slot, waiting up to wait. The slot is taken only
// after the body is buffered, so a client trickling its upload holds none.
func acquireInspect(r *http.Request, wait time.Duration) bool {
	select {
	case inspectSlots <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case inspectSlots <- struct{}{}:
		return true
	case <-t.C:
	case <-r.Context().Done():
	}
	inspectShed.Add(1)
	return false
}

// Check runs r through the WAF using clientIP as the real remote address.
// A body the rule engine will inspect is buffered so the proxy can read it
// again afterwards; one it will not (see inspectionFor) is left on the socket
// and streams straight through. Repeated byte-identical requests (same
// method/host/path/query/body — a flood or scanner replaying the same probe)
// can skip the Coraza transaction entirely and reuse a recent verdict; see
// verdictcache.go.
func (e *Engine) Check(r *http.Request, clientIP string) (*Result, error) {
	return e.CheckWithOptions(r, clientIP, CheckOptions{})
}

// CheckWithOptions is Check with request-scoped policy from the matched
// service. Its zero-value options are identical to Check.
func (e *Engine) CheckWithOptions(r *http.Request, clientIP string, opts CheckOptions) (*Result, error) {
	if !e.enabled {
		return &Result{}, nil
	}

	// Buffer body up front — never more than the limit for its kind plus one
	// byte: an uncapped io.ReadAll would allocate a whole multi-GB (or
	// chunked, no-Content-Length) upload in RAM before any limit was
	// consulted, so a handful of concurrent large POSTs could exhaust
	// memory. The extra byte is what distinguishes "exactly at the limit"
	// from "over it".
	//
	// A body the rule engine will not look at is never touched at all: r.Body
	// is left as the socket, so the upload streams to the backend instead of
	// landing in this process first.
	var body []byte
	hadBody := r.Body != nil && r.Body != http.NoBody
	mode := inspectSkip
	if hadBody {
		mode = inspectionFor(r.Header.Get("Content-Type"))
		if opts.StreamBody || opts.AllowLargeJavaScriptUploads && isJavaScriptMediaType(r.Header.Get("Content-Type")) {
			mode = inspectSkip
		}
	}

	// buffered means `body` holds the request in full — trivially true when
	// there is no body at all. It gates the verdict cache below.
	buffered := !hadBody
	if hadBody && mode != inspectSkip {
		limit := int64(noFilesBodyLimit)
		if mode == inspectFiles {
			limit = requestBodyLimit
			if opts.MultipartLimit > 0 {
				limit = min(opts.MultipartLimit, MaxMultipartLimit)
			}
		}
		if r.ContentLength > limit {
			// Declared over the limit (#389): refuse before reading a byte,
			// rather than buffer the limit's worth first only to refuse.
			return &Result{Blocked: true, Status: http.StatusRequestEntityTooLarge, Action: "deny"}, nil
		}
		orig := r.Body
		if opts.SetReadDeadline != nil {
			n := limit
			if r.ContentLength >= 0 && r.ContentLength < n {
				n = r.ContentLength
			}
			_ = opts.SetReadDeadline(time.Now().Add(bodyGrace + time.Duration(n/bodyMinRate)*time.Second))
		}
		b, err := io.ReadAll(io.LimitReader(orig, limit+1))
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				bodyTimeouts.Add(1)
				return nil, ErrBodyTimeout
			}
			return nil, fmt.Errorf("%w: %w", ErrBodyRead, err)
		}
		if opts.SetReadDeadline != nil {
			// The rest of the request (an over-limit multipart tail, the
			// next keep-alive request) is not on this clock.
			_ = opts.SetReadDeadline(time.Time{})
		}
		body = b
		switch {
		case int64(len(body)) <= limit:
			r.Body = &Buffered{bytes.NewReader(body), body}
			buffered = true
		default:
			// Over the limit for its kind. Check refuses it rather than
			// Coraza: Coraza ignores the no-files limit (see
			// noFilesBodyLimit), and its multipart limit is set to
			// MaxMultipartLimit so a service can raise its own (#319). r.Body
			// is restored so the request stays well-formed for whatever
			// unwinds it.
			r.Body = &bodyReplay{Reader: io.MultiReader(bytes.NewReader(body), orig), Closer: orig}
			return &Result{Blocked: true, Status: http.StatusRequestEntityTooLarge, Action: "deny"}, nil
		}
	}

	// Request-schema validation (issue #75): a per-service JSON Schema check
	// that complements CRS rather than replacing it — CRS catches known
	// attack patterns, this catches "not a valid request for this endpoint
	// at all" regardless of whether it looks malicious. Runs against bytes
	// already buffered above, so it's cheap and adds no I/O. Only ever
	// applies to a full, JSON-declared body — hadBody guards against a
	// bodyless request that happens to carry a stray JSON Content-Type.
	//
	// An OpenAPI spec (issue #190) goes first and wins over the plain schema
	// for every operation it declares.
	logAction := ""
	declared := false
	path := opts.Path
	if path == "" {
		path = r.URL.Path
	}
	if e.mcp != nil {
		if status := e.mcp.check(r, path, body, hadBody); status != 0 {
			if e.mcp.enforce {
				return &Result{Blocked: true, Status: status, Action: "mcp_violation"}, nil
			}
			logAction = "mcp_violation:log"
		}
	}
	if e.graphql != nil {
		if status := e.graphql.check(r, path, body, hadBody, buffered); status != 0 {
			if e.graphql.enforce {
				return &Result{Blocked: true, Status: status, Action: "graphql_violation"}, nil
			}
			if logAction == "" {
				logAction = "graphql_violation:log"
			}
		}
	}
	if e.openapi != nil {
		var status int
		status, declared = e.openapi.check(r, path, body, hadBody, buffered)
		if status != 0 {
			if e.openapi.enforce {
				return &Result{Blocked: true, Status: status, Action: "openapi_violation"}, nil
			}
			if logAction == "" {
				logAction = "openapi_violation:log"
			}
		}
	}
	if !declared && hadBody && buffered && e.schema != nil && isJSONMediaType(r.Header.Get("Content-Type")) {
		if res := e.schema.ValidateJSON(body); !res.IsValid() {
			if e.schemaEnforce {
				return &Result{Blocked: true, Status: http.StatusBadRequest, Action: "schema_violation"}, nil
			}
			if logAction == "" {
				logAction = "schema_violation:log"
			}
		}
	}

	// Only fingerprint a body held in full. A truncated one takes the rare
	// ProcessPartial/Reject path above, where the outcome depends on exactly
	// how much was on the wire rather than on its buffered head; an
	// uninspected one was never read at all, so a fingerprint over it would
	// key two different uploads to the same verdict.
	var cacheKey string
	if buffered {
		cacheKey = fingerprint(r, clientIP, body)
		if cached, ok := e.cache.get(cacheKey); ok {
			result := cached
			if logAction != "" && !result.Blocked {
				result.Action = logAction
			}
			return &result, nil
		}
	}

	if len(body) > heavyBody {
		if !acquireInspect(r, inspectWait) {
			return nil, ErrBusy
		}
		defer func() { <-inspectSlots }()
	}
	result, err := e.evaluate(r, clientIP, body, hadBody && mode != inspectSkip)
	if err != nil {
		return nil, err
	}
	if logAction != "" && !result.Blocked {
		result.Action = logAction
	}
	if cacheKey != "" {
		e.cache.put(cacheKey, *result)
	}
	return result, nil
}

// evaluate runs the actual Coraza transaction against the already-buffered
// body. Split out of Check so the verdict-cache fast path above never has to
// touch a coraza.Transaction at all.
func (e *Engine) evaluate(r *http.Request, clientIP string, body []byte, inspectBody bool) (*Result, error) {
	tx := e.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	tx.ProcessConnection(clientIP, 0, "", 0)
	tx.ProcessURI(r.RequestURI, r.Method, r.Proto)

	for name, vals := range r.Header {
		for _, v := range vals {
			tx.AddRequestHeader(name, v)
		}
	}
	// Ensure Host is always set even when it's not in r.Header.
	tx.AddRequestHeader("Host", r.Host)

	if it := tx.ProcessRequestHeaders(); it != nil {
		return blocked(tx, it), nil
	}

	if inspectBody {
		if it, _, err := tx.WriteRequestBody(body); err != nil {
			return nil, fmt.Errorf("waf body write: %w", err)
		} else if it != nil {
			return blocked(tx, it), nil
		}
	}

	it, err := tx.ProcessRequestBody()
	if err != nil {
		return nil, fmt.Errorf("waf body process: %w", err)
	}
	if it != nil {
		return blocked(tx, it), nil
	}

	return &Result{}, nil
}

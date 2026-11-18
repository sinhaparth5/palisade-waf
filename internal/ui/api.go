package ui

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"palisade/internal/notify/metrics"
	"palisade/internal/security/waf"
	"palisade/internal/services"
	"palisade/internal/storage"

	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
)

// apiKeyTouchThrottle bounds how often a successful auth writes last_used_at
// back to SQLite, so a scripted client hammering the API doesn't turn into
// a write per request on the single SQLite writer.
const apiKeyTouchThrottle = time.Minute

// newAPIKey generates a bearer token of the form "cwaf_<40 hex chars>"
// (160 bits of entropy from crypto/rand) plus the SHA-256 hex digest used
// for storage/lookup and a short, non-secret prefix used for display.
func newAPIKey() (raw, prefix, hash string, err error) {
	b := make([]byte, 20)
	if _, err = rand.Read(b); err != nil {
		return "", "", "", err
	}
	raw = "cwaf_" + hex.EncodeToString(b)
	prefix = raw[:13] // "cwaf_" + 8 hex chars: enough to tell keys apart, not enough to guess
	sum := sha256.Sum256([]byte(raw))
	hash = hex.EncodeToString(sum[:])
	return raw, prefix, hash, nil
}

// apiKeyAuth authenticates /api/v1/* requests via "Authorization: Bearer
// <key>" instead of the session cookie. It never redirects (there's no login
// page for an API client to be sent to) and skips csrfProtect: a bearer
// token lives in a header, not a cookie, so CSRF doesn't apply to it.
func (h *Handler) apiKeyAuth(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if p := replayOf(c.Request()); p != nil {
			c.Set("audit_actor", p.actor)
			return next(c)
		}
		ip := h.clientIP(c.Request())
		if wait, locked := h.apiKeyLimiter.blocked(ip); locked {
			return c.JSON(http.StatusTooManyRequests, map[string]string{
				"error": "too many failed attempts, retry in " + wait.Round(time.Second).String(),
			})
		}

		auth := c.Request().Header.Get("Authorization")
		token, ok := strings.CutPrefix(auth, "Bearer ")
		token = strings.TrimSpace(token)
		if !ok || token == "" {
			if h.apiKeyLimiter.fail(ip) {
				return c.JSON(http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
			}
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "missing or invalid Authorization header"})
		}

		sum := sha256.Sum256([]byte(token))
		key, err := h.db.ValidateAPIKey(hex.EncodeToString(sum[:]))
		if err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		if key == nil {
			if h.apiKeyLimiter.fail(ip) {
				return c.JSON(http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
			}
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "invalid API key"})
		}
		h.apiKeyLimiter.success(ip)

		if key.LastUsedAt == nil || time.Since(*key.LastUsedAt) > apiKeyTouchThrottle {
			id := key.ID
			h.db.Go(func() {
				if err := h.db.TouchAPIKey(id); err != nil {
					log.Printf("api key touch: %v", err)
				}
			})
		}

		c.Set("api_key_id", key.ID)
		c.Set("api_key_read_only", key.ReadOnly)
		c.Set("audit_actor", fmt.Sprintf("api key %s (%s)", key.Name, key.Prefix))
		return next(c)
	}
}

// requireWrite 403s a request authenticated by a read-only API key. Applied
// per-route to every mutating endpoint below rather than group-wide, since a
// read-only key must still reach every GET endpoint.
func (h *Handler) requireWrite(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if ro, _ := c.Get("api_key_read_only").(bool); ro {
			return apiError(c, http.StatusForbidden, "this API key is read-only")
		}
		return next(c)
	}
}

// RegisterAPI mounts the bearer-token-authenticated REST API at
// {admin.path}/api/v1/*, as a sibling to (not nested inside) the
// session-cookie-authenticated group Register builds; see apiKeyAuth for
// why it skips sessionAuth/csrfProtect. hostGuard runs first, same as the
// admin UI group, so this API is likewise unreachable on a service's own
// domain (see hostGuard in handlers.go).
func (h *Handler) RegisterAPI(e *echo.Echo) {
	api := e.Group(h.cfg.Admin.Path + "/api/v1")
	api.Use(h.hostGuard, middleware.BodyLimit(1<<20), h.apiKeyAuth, h.auditLog)

	api.GET("/services", h.APIListServices)
	api.POST("/services", h.APICreateService, h.requireWrite)
	api.GET("/services/:id", h.APIGetService)
	api.PUT("/services/:id", h.APIUpdateService, h.requireWrite)
	api.DELETE("/services/:id", h.APIDeleteService, h.requireWrite)
	api.POST("/services/:id/purge", h.APIPurgeService, h.requireWrite)

	api.GET("/ip-rules", h.APIListIPRules)
	api.POST("/ip-rules", h.APICreateIPRule, h.requireWrite)
	api.DELETE("/ip-rules/:id", h.APIDeleteIPRule, h.requireWrite)

	api.GET("/waf-rules/custom", h.APIListCustomRules)
	api.POST("/waf-rules/custom", h.APICreateCustomRule, h.requireWrite)
	api.PUT("/waf-rules/custom/:id", h.APIUpdateCustomRule, h.requireWrite)
	api.DELETE("/waf-rules/custom/:id", h.APIDeleteCustomRule, h.requireWrite)

	api.GET("/bans", h.APIListBans)
	api.POST("/bans", h.APICreateBan, h.requireWrite)
	api.DELETE("/bans/:id", h.APIDeleteBan, h.requireWrite)

	// Read-only views for terminal clients (issue #243).
	api.GET("/logs", h.APIListLogs)
	api.GET("/logs/stream", h.APILogsStream)
	api.GET("/logs/:id", h.LogDetail) // headers were redacted at capture
	api.GET("/stats", h.APIStats)
	api.GET("/geo-rules", h.APIListGeoRules)
	api.GET("/rule-exceptions", h.APIListRuleExceptions)
	api.GET("/vpatches", h.APIListVPatches)

	// Writes for the same three (issue #262).
	api.POST("/geo-rules", h.APICreateGeoRule, h.requireWrite)
	api.DELETE("/geo-rules/:id", h.APIDeleteGeoRule, h.requireWrite)
	api.POST("/rule-exceptions", h.APICreateRuleException, h.requireWrite)
	api.DELETE("/rule-exceptions/global/:id", h.APIDeleteRuleException, h.requireWrite)
	api.DELETE("/rule-exceptions/services/:id", h.APIDeleteRuleException, h.requireWrite)
	api.PUT("/vpatches/:id", h.APISetVPatch, h.requireWrite)

	// Same exposition as the session-authed /metrics, reachable with a bearer
	// key so a Prometheus scrape job can authenticate (a read-only key is enough).
	api.GET("/metrics", echo.WrapHandler(metrics.Handler()))

	// Read-only MCP server (issue #309); no requireWrite so read-only keys work.
	api.POST("/mcp", h.mcpHandler(e))
	api.GET("/mcp", func(c *echo.Context) error { // no server-sent event stream
		return apiError(c, http.StatusMethodNotAllowed, "POST JSON-RPC messages")
	})
}

// lookupError answers a failed lookup by id: 404 with msg for a missing
// row, 500 for a DB failure (never "not found" for a row that may exist).
func lookupError(c *echo.Context, err error, msg string) error {
	if errors.Is(err, sql.ErrNoRows) {
		return apiError(c, http.StatusNotFound, msg)
	}
	return apiError(c, http.StatusInternalServerError, err.Error())
}

// apiError answers an /api/v1 caller with {"error": msg}, the body the CLI
// reads. A handler shared with the session group answers the React app with
// the jsonError contract instead, and a 5xx without its text (jsonErrors
// logs it).
func apiError(c *echo.Context, status int, msg string) error {
	if currentUser(c) != nil {
		if status >= http.StatusInternalServerError {
			return errors.New(msg)
		}
		code := errorCodes[status]
		if code == "" {
			code = "error"
		}
		return &jsonError{Status: status, Code: code, Message: msg}
	}
	return c.JSON(status, map[string]string{"error": msg})
}

// ── Services ─────────────────────────────────────────────────────────────────

func (h *Handler) APIListServices(c *echo.Context) error {
	return c.JSON(http.StatusOK, h.registry.List())
}

func (h *Handler) APIGetService(c *echo.Context) error {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid id")
	}
	svc, err := h.db.GetService(id)
	if err != nil {
		return lookupError(c, err, "service not found")
	}
	return c.JSON(http.StatusOK, svc)
}

// APIPurgeService evicts a service's cached objects from Varnish — all of
// them, or only those under the optional JSON "path" prefix. Meant for
// deploy pipelines (purge right after shipping new content).
func (h *Handler) APIPurgeService(c *echo.Context) error {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid id")
	}
	var req struct {
		Path string `json:"path"`
	}
	if c.Request().ContentLength != 0 {
		if err := c.Bind(&req); err != nil {
			return apiError(c, http.StatusBadRequest, "invalid JSON body")
		}
	}
	svc, err := h.db.GetService(id)
	if err != nil {
		return lookupError(c, err, "service not found")
	}
	vcfg, err := h.db.GetVarnishConfig()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if err := services.Purge(vcfg, svc, strings.TrimSpace(req.Path)); err != nil {
		return apiError(c, http.StatusBadRequest, err.Error())
	}
	return c.JSON(http.StatusOK, map[string]string{"status": "purged", "path": req.Path})
}

// apiCreateServiceRequest mirrors the fields accepted by the admin UI's
// service-add wizard (see AddService, ui/services.go).
type apiCreateServiceRequest struct {
	Name       string `json:"name"`
	MatchType  string `json:"match_type"` // "host" | "prefix"
	MatchValue string `json:"match_value"`
	Backend    string `json:"backend"`
	// Optional: several backends to balance across (first = primary),
	// replacing Backend, with the balancing policy and active health check.
	Backends       []string `json:"backends"`
	LBPolicy       string   `json:"lb_policy"` // "round_robin" (default) | "least_conn"
	HealthPath     string   `json:"health_path"`
	HealthInterval int      `json:"health_interval"`
	RPS            float64  `json:"rate_limit_rps"`
	Burst          int      `json:"rate_limit_burst"`
}

func (h *Handler) APICreateService(c *echo.Context) error {
	var req apiCreateServiceRequest
	if err := c.Bind(&req); err != nil {
		return apiError(c, http.StatusBadRequest, "invalid JSON body")
	}
	req.Name = strings.TrimSpace(req.Name)
	req.MatchValue = strings.TrimSpace(req.MatchValue)
	req.Backend = strings.TrimSpace(req.Backend)
	if len(req.Backends) == 0 && req.Backend != "" {
		req.Backends = []string{req.Backend}
	}
	for i := range req.Backends {
		req.Backends[i] = strings.TrimSpace(req.Backends[i])
	}

	if req.Name == "" || req.MatchValue == "" || len(req.Backends) == 0 || (req.MatchType != "host" && req.MatchType != "prefix") {
		return apiError(c, http.StatusBadRequest, "name, backend (or backends), match_type (host|prefix), and match_value are required")
	}
	if err := services.ValidateBackends(req.Backends, req.HealthPath, req.HealthInterval); err != nil {
		return apiError(c, http.StatusBadRequest, err.Error())
	}
	for _, b := range req.Backends {
		if err := services.Probe(b); err != nil {
			return apiError(c, http.StatusBadRequest, b+": "+err.Error()+". Fix the backend and try again.")
		}
	}
	if req.RPS < 0 {
		req.RPS = 0
	}
	if req.Burst < 0 {
		req.Burst = 0
	}
	for _, s := range h.registry.List() {
		if s.Name == req.Name {
			return apiError(c, http.StatusConflict, "another service is already called "+req.Name)
		}
	}

	var host, prefix string
	if req.MatchType == "host" {
		host = sanitizeHost(req.MatchValue)
		if _, _, err := services.ValidateHosts(0, host, nil, "", h.registry.List()); err != nil {
			return apiError(c, http.StatusBadRequest, err.Error())
		}
	} else {
		prefix = req.MatchValue
	}

	if err := h.db.AddService(req.Name, host, prefix, req.Backends[0], req.RPS, req.Burst); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if len(req.Backends) > 1 || req.LBPolicy != "" || req.HealthPath != "" {
		list, err := h.db.ListServices()
		if err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
		for _, svc := range list {
			if svc.Name == req.Name {
				if err := h.db.SetServiceBackends(svc.ID, req.Backends, req.LBPolicy, req.HealthPath, req.HealthInterval); err != nil {
					return apiError(c, http.StatusInternalServerError, err.Error())
				}
			}
		}
	}
	if err := h.registry.Reload(h.db); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	for _, svc := range h.registry.List() {
		if svc.Name == req.Name {
			return c.JSON(http.StatusCreated, svc)
		}
	}
	return c.NoContent(http.StatusCreated)
}

// apiUpdateServiceRequest updates the core service fields (mirroring
// storage.DB.UpdateService) plus optional per-service overrides. Pointer
// fields distinguish "omitted" from "explicitly cleared" so a partial
// payload never silently zeroes settings the caller didn't mention.
type apiUpdateServiceRequest struct {
	Name                *string  `json:"name"`
	Host                *string  `json:"host"`
	HostAliases         []string `json:"host_aliases"`   // replaces the whole list, e.g. ["www.example.com"]
	CanonicalHost       *string  `json:"canonical_host"` // "" = no redirect; else host or an alias
	Prefix              *string  `json:"prefix"`
	Backend             *string  `json:"backend"`
	Backends            []string `json:"backends"` // replaces the whole list, first = primary
	LBPolicy            *string  `json:"lb_policy"`
	HealthPath          *string  `json:"health_path"`
	HealthInterval      *int     `json:"health_interval"`
	RPS                 *float64 `json:"rate_limit_rps"`
	Burst               *int     `json:"rate_limit_burst"`
	BotMode             *string  `json:"bot_mode"` // "inherit" | "always" | "off"
	AllowLargeJSUploads *bool    `json:"allow_large_js_uploads"`
	MultipartLimitMB    *int     `json:"multipart_limit_mb"` // 0 = default 12.5 MiB, at most 256
	MalwareScan         *string  `json:"malware_scan"`       // "" | "log" | "block"; needs --clamd
	HTTP3Enabled        *bool    `json:"http3_enabled"`
	CompressEnabled     *bool    `json:"compress_enabled"`
	RequestSchema       *string  `json:"request_schema"` // JSON Schema text; "" (with SchemaMode omitted or "off") disables validation
	SchemaMode          *string  `json:"schema_mode"`    // "off" | "log" | "enforce"
}

func (h *Handler) APIUpdateService(c *echo.Context) error {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid id")
	}
	existing, err := h.db.GetService(id)
	if err != nil {
		return lookupError(c, err, "service not found")
	}

	var req apiUpdateServiceRequest
	if err := c.Bind(&req); err != nil {
		return apiError(c, http.StatusBadRequest, "invalid JSON body")
	}

	routing := req.Name != nil || req.Host != nil || req.HostAliases != nil || req.CanonicalHost != nil || req.Prefix != nil ||
		req.Backend != nil || req.Backends != nil || req.LBPolicy != nil || req.HealthPath != nil || req.HealthInterval != nil
	if existing.DockerManaged && routing {
		return apiError(c, http.StatusConflict, "service is managed by Docker: change the container's palisade.* labels instead")
	}
	if routing {
		name, host, prefix, backend := existing.Name, existing.Host, existing.Prefix, existing.Backend
		if req.Name != nil {
			name = strings.TrimSpace(*req.Name)
		}
		if req.Host != nil {
			host = sanitizeHost(strings.TrimSpace(*req.Host))
		}
		if req.Prefix != nil {
			prefix = strings.TrimSpace(*req.Prefix)
		}
		if req.Backend != nil {
			backend = strings.TrimSpace(*req.Backend)
			if err := services.Validate(backend); err != nil {
				return apiError(c, http.StatusBadRequest, err.Error())
			}
		}
		if name == "" || backend == "" {
			return apiError(c, http.StatusBadRequest, "name and backend cannot be empty")
		}
		aliases, canonical := existing.HostAliases, existing.CanonicalHost
		if req.HostAliases != nil {
			aliases = req.HostAliases
		}
		if req.CanonicalHost != nil {
			canonical = *req.CanonicalHost
		}
		if host == "" {
			aliases, canonical = nil, "" // a prefix-matched service has no names to alias
		}
		aliases, canonical, err = services.ValidateHosts(id, host, aliases, canonical, h.registry.List())
		if err != nil {
			return apiError(c, http.StatusBadRequest, err.Error())
		}

		if err := h.db.UpdateService(id, name, host, prefix, backend); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
		if err := h.db.SetServiceHosts(id, aliases, canonical); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
		if req.Backend != nil || req.Backends != nil || req.LBPolicy != nil || req.HealthPath != nil || req.HealthInterval != nil {
			backends := append([]string{backend}, existing.ExtraBackends...)
			policy, healthPath, interval := existing.LBPolicy, existing.HealthPath, existing.HealthInterval
			if req.Backends != nil {
				backends = backends[:0]
				for _, b := range req.Backends {
					backends = append(backends, strings.TrimSpace(b))
				}
			}
			if req.LBPolicy != nil {
				policy = *req.LBPolicy
			}
			if req.HealthPath != nil {
				healthPath = strings.TrimSpace(*req.HealthPath)
			}
			if req.HealthInterval != nil {
				interval = *req.HealthInterval
			}
			if err := services.ValidateBackends(backends, healthPath, interval); err != nil {
				return apiError(c, http.StatusBadRequest, err.Error())
			}
			if err := h.db.SetServiceBackends(id, backends, policy, healthPath, interval); err != nil {
				return apiError(c, http.StatusInternalServerError, err.Error())
			}
		}
	}
	if req.RPS != nil || req.Burst != nil {
		rps, burst := existing.RateLimitRPS, existing.RateLimitBurst
		if req.RPS != nil {
			rps = *req.RPS
		}
		if req.Burst != nil {
			burst = *req.Burst
		}
		if err := h.db.SetServiceRateLimit(id, rps, burst); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
	}
	if req.BotMode != nil {
		mode := *req.BotMode
		if mode != "inherit" && mode != "always" && mode != "off" {
			return apiError(c, http.StatusBadRequest, "bot_mode must be inherit, always, or off")
		}
		if err := h.db.SetServiceBotMode(id, mode); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
	}
	if req.AllowLargeJSUploads != nil {
		if err := h.db.SetServiceLargeJSUploads(id, *req.AllowLargeJSUploads); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
	}
	if req.MultipartLimitMB != nil {
		if !validMultipartMB(*req.MultipartLimitMB) {
			return apiError(c, http.StatusBadRequest, multipartRangeErr)
		}
		if err := h.db.SetServiceMultipartLimit(id, *req.MultipartLimitMB); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
	}
	if req.MalwareScan != nil {
		if !validMalwareScan(*req.MalwareScan) {
			return apiError(c, http.StatusBadRequest, malwareScanErr)
		}
		if err := h.db.SetServiceMalwareScan(id, *req.MalwareScan); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
	}
	if req.HTTP3Enabled != nil {
		if err := h.db.SetServiceHTTP3(id, *req.HTTP3Enabled); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
	}
	if req.CompressEnabled != nil {
		if err := h.db.SetServiceCompress(id, *req.CompressEnabled); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
	}
	schemaChanged := req.RequestSchema != nil || req.SchemaMode != nil
	if schemaChanged {
		schemaJSON, mode := existing.RequestSchema, existing.SchemaMode
		if req.RequestSchema != nil {
			schemaJSON = *req.RequestSchema
		}
		if req.SchemaMode != nil {
			mode = *req.SchemaMode
		}
		if mode != "off" && mode != "log" && mode != "enforce" {
			return apiError(c, http.StatusBadRequest, "schema_mode must be off, log, or enforce")
		}
		if schemaJSON != "" && mode != "off" {
			if err := waf.ValidateSchema(schemaJSON); err != nil {
				return apiError(c, http.StatusBadRequest, "invalid JSON Schema: "+err.Error())
			}
		}
		if err := h.db.SetServiceSchema(id, schemaJSON, mode); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
	}

	if err := h.registry.Reload(h.db); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	// Per-service WAF engines are keyed by name, so a rename rebuilds them.
	if (req.AllowLargeJSUploads != nil || schemaChanged || (req.Name != nil && strings.TrimSpace(*req.Name) != existing.Name)) && h.reloadWAF != nil {
		h.reloadWAF()
	}
	svc, err := h.db.GetService(id)
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusOK, svc)
}

func (h *Handler) APIDeleteService(c *echo.Context) error {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid id")
	}
	if err := h.db.RemoveService(id); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if err := h.registry.Reload(h.db); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.NoContent(http.StatusNoContent)
}

// ── IP rules ─────────────────────────────────────────────────────────────────

// normalizeIPOrCIDR accepts a plain IP or CIDR range and returns its
// canonical string form, the same normalization AddIPRule (ui/iprules.go)
// applies, kept here so both the HTMX and REST paths agree on stored form.
func normalizeIPOrCIDR(ip string) (string, error) {
	if _, network, err := net.ParseCIDR(ip); err == nil {
		return network.String(), nil
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		if v4 := parsed.To4(); v4 != nil {
			return v4.String(), nil
		}
		return parsed.String(), nil
	}
	return "", &net.ParseError{Type: "IP address or CIDR", Text: ip}
}

func (h *Handler) APIListIPRules(c *echo.Context) error {
	rules, err := h.db.ListIPRules()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusOK, rules)
}

type apiIPRuleRequest struct {
	AppName  string `json:"app_name"`
	IP       string `json:"ip"`
	RuleType string `json:"rule_type"` // "block" | "allow"
}

func (h *Handler) APICreateIPRule(c *echo.Context) error {
	var req apiIPRuleRequest
	if err := c.Bind(&req); err != nil {
		return apiError(c, http.StatusBadRequest, "invalid JSON body")
	}
	if req.RuleType != "block" && req.RuleType != "allow" {
		return apiError(c, http.StatusBadRequest, "rule_type must be block or allow")
	}
	ip, err := normalizeIPOrCIDR(strings.TrimSpace(req.IP))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid IP or CIDR (e.g. 1.2.3.4, ::1, or 10.0.0.0/8)")
	}
	if err := h.db.AddIPRule(req.AppName, ip, req.RuleType); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if err := h.ipbl.Reload(h.db); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusCreated, map[string]string{"app_name": req.AppName, "ip": ip, "rule_type": req.RuleType})
}

func (h *Handler) APIDeleteIPRule(c *echo.Context) error {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid id")
	}
	if err := h.db.RemoveIPRule(id); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if err := h.ipbl.Reload(h.db); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.NoContent(http.StatusNoContent)
}

// ── Bans ─────────────────────────────────────────────────────────────────────
//
// There is no separate ban table: a "ban" is a global (app_name=="") block
// row in ip_rules, same as the autoban package writes (see IPRule.Auto()).
// These endpoints are a filtered, purpose-named view over the same CRUD as
// the IP-rules endpoints above, not a distinct subsystem.

// apiBanNotePrefix marks API-initiated bans. Autoban writes its own
// "Auto-banned — " prefix (autoban/autoban.go), so the IP Rules page's
// "Auto" badge logic can still tell the two sources apart.
const apiBanNotePrefix = "Banned via API — "

func (h *Handler) APIListBans(c *echo.Context) error {
	rules, err := h.db.ListIPRules()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	bans := make([]storage.IPRule, 0, len(rules))
	for _, r := range rules {
		if r.AppName == "" && r.RuleType == "block" {
			bans = append(bans, r)
		}
	}
	return c.JSON(http.StatusOK, bans)
}

type apiBanRequest struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
}

func (h *Handler) APICreateBan(c *echo.Context) error {
	var req apiBanRequest
	if err := c.Bind(&req); err != nil {
		return apiError(c, http.StatusBadRequest, "invalid JSON body")
	}
	ip, err := normalizeIPOrCIDR(strings.TrimSpace(req.IP))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid IP or CIDR (e.g. 1.2.3.4, ::1, or 10.0.0.0/8)")
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "no reason given"
	}
	if err := h.db.AddIPRuleWithNote("", ip, "block", apiBanNotePrefix+reason); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if err := h.ipbl.Reload(h.db); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusCreated, map[string]string{"ip": ip, "note": apiBanNotePrefix + reason})
}

// APIDeleteBan unbans by ip_rules row id. It's identical to deleting any other
// IP rule (auto-banned or manual), since that's literally what unban is
// today on the IP Rules page.
func (h *Handler) APIDeleteBan(c *echo.Context) error {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid id")
	}
	if err := h.db.RemoveIPRule(id); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if err := h.ipbl.Reload(h.db); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.NoContent(http.StatusNoContent)
}

// ── Read-only views (issue #243) ─────────────────────────────────────────────

const (
	apiLogsDefaultLimit = 50
	apiLogsMaxLimit     = 500
	apiStreamPing       = 30 * time.Second // under Cloudflare's 100s idle cut
)

// APIListLogs pages request logs newest first. Query: app, ip, fp (a JA4
// or HTTP/2 fingerprint), status
// (2xx|3xx|4xx|5xx|blocked|cache_error|mqtt), from/to (RFC 3339), limit, offset.
func (h *Handler) APIListLogs(c *echo.Context) error {
	f := storage.LogFilter{
		AppName:     c.QueryParam("app"),
		IP:          c.QueryParam("ip"),
		StatusClass: c.QueryParam("status"),
		Fingerprint: c.QueryParam("fp"),
		Limit:       apiLogsDefaultLimit,
	}
	if s := scopeOf(c); s != nil { // the session group's /api/logs; API keys are never scoped
		f.AppNames = s.names()
	}
	for _, p := range []struct {
		name string
		dst  *time.Time
	}{{"from", &f.From}, {"to", &f.To}} {
		if v := c.QueryParam(p.name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return apiError(c, http.StatusBadRequest, p.name+" must be RFC 3339")
			}
			*p.dst = t
		}
	}
	if v := c.QueryParam("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return apiError(c, http.StatusBadRequest, "invalid limit")
		}
		f.Limit = min(n, apiLogsMaxLimit)
	}
	if v := c.QueryParam("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return apiError(c, http.StatusBadRequest, "invalid offset")
		}
		f.Offset = n
	}
	rows, total, err := h.db.ListRequestsFiltered(f)
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if rows == nil {
		rows = []storage.LogRow{}
	}
	return c.JSON(http.StatusOK, map[string]any{"total": total, "logs": rows})
}

// APILogsStream sends each new request log as a JSON server-sent event,
// with a comment line every apiStreamPing so idle proxies keep it open.
func (h *Handler) APILogsStream(c *echo.Context) error {
	w := c.Response()
	rc := http.NewResponseController(w) // unlike echo's Flush, never panics
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	// Subscribe before the headers go out, so nothing logged after the
	// client sees 200 is missed.
	ch := h.broadcaster.Subscribe()
	defer h.broadcaster.Unsubscribe(ch)
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()
	ping := time.NewTicker(apiStreamPing)
	defer ping.Stop()

	for {
		select {
		case entry, ok := <-ch:
			if !ok {
				return nil
			}
			b, err := json.Marshal(entry) // HeadersJSON is json:"-"
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "data: %s\n\n", b)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
		case <-c.Request().Context().Done():
			return nil
		}
		_ = rc.Flush()
	}
}

// APIStats returns the dashboard numbers: totals, the last-minute strip,
// top firing rules and top blocked countries (last 24h).
func (h *Handler) APIStats(c *echo.Context) error {
	totals, err := h.db.GetStats()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	glance, err := h.db.GetAtAGlanceStats()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	rules, err := h.db.GetTopFiringRules(10)
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	countries, err := h.db.GetTopBlockedCountries(10, 24)
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	ips, err := h.db.GetTopBlockedIPs(10, 24)
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusOK, map[string]any{
		"totals":                totals,
		"at_a_glance":           glance,
		"top_rules":             rules,
		"top_blocked_countries": countries,
		"top_blocked_ips":       ips,
	})
}

func (h *Handler) APIListGeoRules(c *echo.Context) error {
	rules, err := h.db.ListGeoRules()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusOK, rules)
}

// APIListRuleExceptions returns the globally disabled rules and the
// per-service exceptions.
func (h *Handler) APIListRuleExceptions(c *echo.Context) error {
	global, err := h.db.ListDisabledWAFRules()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	perService, err := h.db.ListWAFServiceExceptions()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusOK, map[string]any{"global": global, "services": perService})
}

// APIListVPatches returns the shipped virtual patches with hit counts and
// where each is switched off.
func (h *Handler) APIListVPatches(c *echo.Context) error {
	disabled, err := h.db.ListDisabledWAFRules()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	exceptions, err := h.db.ListWAFServiceExceptions()
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	views, err := h.vpatchViews(disabled, exceptions)
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusOK, views)
}

// ── Geo rules, rule exceptions, virtual patches (issue #262) ─────────────────

type apiGeoRuleRequest struct {
	AppName     string `json:"app_name"`
	CountryCode string `json:"country_code"`
	RuleType    string `json:"rule_type"` // "block" | "allow"
}

func (h *Handler) APICreateGeoRule(c *echo.Context) error {
	var req apiGeoRuleRequest
	if err := c.Bind(&req); err != nil {
		return apiError(c, http.StatusBadRequest, "invalid JSON body")
	}
	code := strings.ToUpper(strings.TrimSpace(req.CountryCode))
	if len(code) != 2 || strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return apiError(c, http.StatusBadRequest, "country_code must be a two-letter ISO code")
	}
	if req.RuleType != "block" && req.RuleType != "allow" {
		return apiError(c, http.StatusBadRequest, "rule_type must be block or allow")
	}
	if req.AppName != "" && !h.serviceExists(req.AppName) {
		return apiError(c, http.StatusBadRequest, "unknown service")
	}
	if err := h.db.AddGeoRule(req.AppName, code, req.RuleType); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if err := h.reloadGeo(); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusCreated, map[string]string{"app_name": req.AppName, "country_code": code, "rule_type": req.RuleType})
}

func (h *Handler) APIDeleteGeoRule(c *echo.Context) error {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid id")
	}
	if err := h.db.RemoveGeoRule(id); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	if err := h.reloadGeo(); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.NoContent(http.StatusNoContent)
}

// reloadGeo applies geo rule changes to the blocker and the threat score,
// as the admin UI handlers do.
func (h *Handler) reloadGeo() error {
	if err := h.geoBl.Reload(h.db); err != nil {
		return err
	}
	rules, err := h.db.ListGeoRules()
	if err != nil {
		return err
	}
	h.scorer.ReloadGeoRules(rules)
	return nil
}

func (h *Handler) serviceExists(name string) bool {
	_, ok := h.registry.Proxy(name)
	return ok
}

type apiRuleExceptionRequest struct {
	RuleID  int    `json:"rule_id"`
	Service string `json:"service"` // "" = every service
	Reason  string `json:"reason"`
}

// APICreateRuleException turns a WAF rule off globally or for one service.
// Saving an existing exception again updates its reason.
func (h *Handler) APICreateRuleException(c *echo.Context) error {
	var req apiRuleExceptionRequest
	if err := c.Bind(&req); err != nil {
		return apiError(c, http.StatusBadRequest, "invalid JSON body")
	}
	if req.RuleID <= 0 {
		return apiError(c, http.StatusBadRequest, "rule_id must be a positive number")
	}
	req.Service, req.Reason = strings.TrimSpace(req.Service), strings.TrimSpace(req.Reason)
	if req.Service != "" && !h.serviceExists(req.Service) {
		return apiError(c, http.StatusBadRequest, "unknown service")
	}
	if err := h.setRuleOff(req.RuleID, req.Service, req.Reason); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusCreated, req)
}

// APIDeleteRuleException removes one exception by the row id the list
// returns under "global" or "services".
func (h *Handler) APIDeleteRuleException(c *echo.Context) error {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid id")
	}
	if strings.Contains(c.Path(), "/rule-exceptions/global/") {
		err = h.db.EnableWAFRule(id)
	} else {
		err = h.db.EnableWAFRuleForService(id)
	}
	if err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	h.reloadWAF()
	return c.NoContent(http.StatusNoContent)
}

// setRuleOff stores a global or per-service exception and rebuilds the WAF.
func (h *Handler) setRuleOff(ruleID int, service, reason string) error {
	var err error
	if service == "" {
		err = h.db.DisableWAFRule(ruleID, reason)
	} else {
		err = h.db.DisableWAFRuleForService(service, ruleID, reason)
	}
	if err != nil {
		return err
	}
	h.reloadWAF()
	return nil
}

type apiVPatchRequest struct {
	Enabled *bool  `json:"enabled"`
	Service string `json:"service"` // "" = every service
	Reason  string `json:"reason"`
}

// APISetVPatch turns a virtual patch on or off, globally or for one service.
// Off is an ordinary rule exception; on removes the matching one.
func (h *Handler) APISetVPatch(c *echo.Context) error {
	ruleID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		return apiError(c, http.StatusBadRequest, "invalid id")
	}
	known := false
	for _, p := range waf.VPatches() {
		known = known || p.RuleID == ruleID
	}
	if !known {
		return apiError(c, http.StatusNotFound, "no virtual patch with that rule id")
	}
	var req apiVPatchRequest
	if err := c.Bind(&req); err != nil || req.Enabled == nil {
		return apiError(c, http.StatusBadRequest, `body must be {"enabled": true|false}`)
	}
	req.Service = strings.TrimSpace(req.Service)
	if req.Service != "" && !h.serviceExists(req.Service) {
		return apiError(c, http.StatusBadRequest, "unknown service")
	}
	if !*req.Enabled {
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "Turned off via API"
		}
		if err := h.setRuleOff(ruleID, req.Service, reason); err != nil {
			return apiError(c, http.StatusInternalServerError, err.Error())
		}
	} else if err := h.removeRuleOff(ruleID, req.Service); err != nil {
		return apiError(c, http.StatusInternalServerError, err.Error())
	}
	return h.APIListVPatches(c)
}

// removeRuleOff deletes the exception for ruleID (global, or for service)
// and rebuilds the WAF if there was one.
func (h *Handler) removeRuleOff(ruleID int, service string) error {
	var ids []int64
	if service == "" {
		rows, err := h.db.ListDisabledWAFRules()
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.RuleID == ruleID {
				ids = append(ids, r.ID)
			}
		}
	} else {
		rows, err := h.db.ListWAFServiceExceptions()
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.RuleID == ruleID && r.ServiceName == service {
				ids = append(ids, r.ID)
			}
		}
	}
	for _, id := range ids {
		var err error
		if service == "" {
			err = h.db.EnableWAFRule(id)
		} else {
			err = h.db.EnableWAFRuleForService(id)
		}
		if err != nil {
			return err
		}
	}
	if len(ids) > 0 {
		h.reloadWAF()
	}
	return nil
}

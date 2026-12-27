package ui

import (
	"fmt"
	"net/http"
	"palisade/internal/security/mqtt"
	"reflect"
	"strings"
	"testing"
	"time"

	"palisade/internal/security/waf"
	"palisade/internal/storage"
)

type servicesPage struct {
	Services []serviceJSON `json:"services"`
	Varnish  bool          `json:"varnish"`
}

func (env *adminEnv) services(t *testing.T, session string) []serviceJSON {
	t.Helper()
	var p servicesPage
	if rec := env.doJSON(session, http.MethodGet, "/admin/api/services", nil, &p); rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	return p.Services
}

// TestServicesJSON: add, rename, hosts, backends, rate limit and delete
// through the React page's routes, with field errors and roles.
func TestServicesJSON(t *testing.T) {
	env := newAdminEnv(t)
	const base = "/admin/api/services"
	add := map[string]any{"name": "blog", "match_type": "host", "match_value": "https://blog.example.com/", "backend": env.backend.URL, "rate_limit_rps": 5}
	if rec := env.doJSON(env.session, http.MethodPost, base, add, nil); rec.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	if rec := env.doJSON(env.session, http.MethodPost, base, add, nil); rec.Code != http.StatusConflict {
		t.Errorf("duplicate name: %d %s", rec.Code, rec.Body)
	}
	if rec := env.doJSON(env.session, http.MethodPost, base, map[string]any{"name": "x", "match_type": "host", "match_value": "x.example.com", "backend": "http://127.0.0.1:1"}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("unreachable backend: %d %s", rec.Code, rec.Body)
	}
	list := env.services(t, env.session)
	if len(list) != 1 || list[0].Host != "blog.example.com" || list[0].RateLimit.RPS != 5 || list[0].Backends.LBPolicy != "round_robin" || list[0].Bot.Mode != "inherit" {
		t.Fatalf("list = %+v", list)
	}
	svc := "/admin/api/services/" + itoa(list[0].ID)

	for _, tc := range []struct {
		path  string
		body  any
		field string
	}{
		{"/name", map[string]string{"name": " "}, "name"},
		{"/hosts", svcHosts{Aliases: []string{"bad host"}}, "aliases"},
		{"/backends", svcBackends{URLs: []string{env.backend.URL}, LBPolicy: "random"}, "lb_policy"},
		{"/backends", svcBackends{URLs: []string{" "}, LBPolicy: "round_robin"}, "urls"},
		{"/backends", svcBackends{URLs: []string{env.backend.URL}, LBPolicy: "round_robin", CA: "not pem"}, "ca"},
		{"/rate-limit", svcRateLimit{RPS: -1}, "rps"},
		{"/rate-limit", svcRateLimit{PathRules: "GET nope"}, "path_rules"},
		// Limits: the form shows which field is over.
		{"/name", map[string]string{"name": strings.Repeat("a", 256)}, "name"},
		{"/backends", svcBackends{URLs: []string{env.backend.URL}, LBPolicy: "round_robin", HealthInterval: 3601}, "health_interval"},
		{"/bot", svcBot{Mode: "inherit", LoginPaths: many(loginPathsMax+1, "/login%d")}, "login_paths"},
		{"/bot", svcBot{Mode: "inherit", BreachFields: []string{strings.Repeat("f", 65)}}, "breach_fields"},
		{"/bot", svcBot{Mode: "inherit", BreachFields: many(11, "f%d")}, "breach_fields"},
		{"/gate", map[string]string{"message": strings.Repeat("m", 501)}, "message"},
		{"/gate", map[string]string{"wait_message": strings.Repeat("m", 501)}, "wait_message"},
		{"/openapi", svcOpenAPI{Mode: "log", Spec: strings.Repeat("a", openAPIMaxBytes+1)}, "spec"},
		{"/mcp", svcMCP{Mode: "block"}, "mode"},
		{"/graphql", svcGraphQL{Mode: "block"}, "mode"},
		{"/csp", svcCSP{Mode: "report", Policy: "script-src " + strings.Repeat("a", 4096)}, "policy"},
		{"/csp", svcCSP{Mode: "report", Policy: "script-src 'self' caf\u00e9.example"}, "policy"},
		{"/csp", svcCSP{Mode: "block"}, "mode"},
		{"/cookies", svcCookies{Enabled: true, Exempt: many(51, "c%d")}, "exempt"},
		{"/policy", svcPolicy{Mode: "enforce", Methods: many(21, "M%d")}, "methods"},
		{"/policy", svcPolicy{Mode: "enforce", ContentTypes: many(31, "a/b%d")}, "content_types"},
		{"/policy", svcPolicy{Mode: "block"}, "mode"},
	} {
		var got jsonError
		if rec := env.doJSON(env.session, http.MethodPut, svc+tc.path, tc.body, &got); rec.Code != http.StatusBadRequest || got.Fields[tc.field] == "" {
			t.Errorf("%s %+v: %d %s, want a %s error", tc.path, tc.body, rec.Code, rec.Body, tc.field)
		}
	}

	for _, tc := range []struct {
		path string
		body any
	}{
		{"/name", map[string]string{"name": "journal"}},
		{"/hosts", svcHosts{Aliases: []string{"www.blog.example.com"}, Canonical: "blog.example.com"}},
		{"/backends", svcBackends{URLs: []string{env.backend.URL, env.backend.URL + "/"}, LBPolicy: "least_conn", HealthPath: "/healthz", HealthInterval: 30}},
		{"/rate-limit", svcRateLimit{RPS: 2.5, Burst: 9, PathRules: "POST /login 5/m 2"}},
	} {
		if rec := env.doJSON(env.session, http.MethodPut, svc+tc.path, tc.body, nil); rec.Code != http.StatusNoContent {
			t.Fatalf("%s: %d %s", tc.path, rec.Code, rec.Body)
		}
	}
	s := env.services(t, env.session)[0]
	if s.Name != "journal" || len(s.Hosts.Aliases) != 1 || s.Hosts.Canonical != "blog.example.com" || len(s.Backends.URLs) != 2 || s.Backends.LBPolicy != "least_conn" ||
		s.Backends.HealthInterval != 30 || s.RateLimit != (svcRateLimit{2.5, 9, "POST /login 5/m 2"}) {
		t.Errorf("after saves = %+v", s)
	}
	if env.h.registry.Match("www.blog.example.com", "/") == nil {
		t.Error("registry not reloaded with the alias")
	}

	viewer := env.sessionAs(storage.RoleViewer)
	if got := env.services(t, viewer); len(got) != 1 {
		t.Errorf("viewer list = %+v", got)
	}
	if rec := env.doJSON(viewer, http.MethodPut, svc+"/name", map[string]string{"name": "x"}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("viewer write: %d", rec.Code)
	}
	if rec := env.doJSON(env.session, http.MethodPut, "/admin/api/services/999/name", map[string]string{"name": "x"}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("missing service: %d", rec.Code)
	}
	if rec := env.doJSON(env.session, http.MethodDelete, svc, nil, nil); rec.Code != http.StatusNoContent || len(env.services(t, env.session)) != 0 {
		t.Errorf("delete: %d", rec.Code)
	}
}

// TestServicesJSONDocker: routing tabs refuse a Docker-managed service, the
// rest stay editable.
func TestServicesJSONDocker(t *testing.T) {
	env := newAdminEnv(t)
	if _, err := env.db.SetDockerService("app", []string{"app.example.com"}, "", []string{env.backend.URL}); err != nil {
		t.Fatal(err)
	}
	if err := env.h.registry.Reload(env.db); err != nil {
		t.Fatal(err)
	}
	s := env.services(t, env.session)[0]
	svc := "/admin/api/services/" + itoa(s.ID)
	if !s.Docker {
		t.Fatal("not marked docker")
	}
	for _, p := range []string{"/name", "/hosts", "/backends"} {
		if rec := env.doJSON(env.session, http.MethodPut, svc+p, map[string]any{}, nil); rec.Code != http.StatusConflict {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	if rec := env.doJSON(env.session, http.MethodPut, svc+"/rate-limit", svcRateLimit{RPS: 1}, nil); rec.Code != http.StatusNoContent {
		t.Errorf("rate limit: %d %s", rec.Code, rec.Body)
	}
}

// TestCacheStatsJSON: off says so; on lists per-service results even when
// varnishstat is missing.
func TestCacheStatsJSON(t *testing.T) {
	env := newAdminEnv(t)
	var got map[string]any
	if rec := env.doJSON(env.session, http.MethodGet, "/admin/api/services/cache-stats", nil, &got); rec.Code != http.StatusOK || got["enabled"] != false {
		t.Fatalf("off: %d %v", rec.Code, got)
	}
	if err := env.db.SetVarnishConfig(storage.VarnishConfig{Enabled: true, Addr: "127.0.0.1:6081"}); err != nil {
		t.Fatal(err)
	}
	got = nil
	if rec := env.doJSON(env.session, http.MethodGet, "/admin/api/services/cache-stats", nil, &got); rec.Code != http.StatusOK || got["enabled"] != true || got["services"] == nil {
		t.Fatalf("on: %d %v", rec.Code, got)
	}
}

// TestServicesJSONBotGateUploads: the Bot, Availability and Uploads tabs
// refuse bad input with field errors, save, and keep the bypass token away
// from viewers.
func TestServicesJSONBotGateUploads(t *testing.T) {
	env := newAdminEnv(t)
	if err := env.db.AddService("blog", "blog.example.com", "", env.backend.URL, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := env.h.registry.Reload(env.db); err != nil {
		t.Fatal(err)
	}
	id := env.services(t, env.session)[0].ID
	svc := "/admin/api/services/" + itoa(id)
	okBot := svcBot{Mode: "always", AI: map[string]string{"training": "block"}}
	okGate := map[string]any{"waiting_room": true, "max_active": 50, "idle_mins": 10}

	for _, tc := range []struct {
		path  string
		body  any
		field string
	}{
		{"/bot", svcBot{Mode: "sometimes"}, "mode"},
		{"/bot", svcBot{Mode: "off", AI: map[string]string{"search": "maybe"}}, "ai_search"},
		{"/bot", svcBot{Mode: "off", LoginPaths: []string{"login"}}, "login_paths"},
		{"/bot", svcBot{Mode: "off", BreachAction: "warn"}, "breach_action"},
		{"/gate", map[string]any{"start": "tomorrow"}, "start"},
		{"/gate", map[string]any{"start": "2026-12-01T10:00", "end": "2026-12-01T09:00"}, "end"},
		{"/gate", map[string]any{"waiting_room": true, "max_active": 0, "idle_mins": 10}, "max_active"},
		{"/gate", map[string]any{"waiting_room": true, "max_active": 5, "idle_mins": 2000}, "idle_mins"},
		{"/uploads", svcUploads{MultipartMB: 300}, "multipart_mb"},
		{"/uploads", svcUploads{MalwareScan: "quarantine"}, "malware_scan"},
		{"/uploads", svcUploads{StreamPaths: "POST"}, "stream_paths"},
		{"/uploads", svcUploads{StreamPaths: "PUT /"}, "stream_paths"},
	} {
		var got jsonError
		if rec := env.doJSON(env.session, http.MethodPut, svc+tc.path, tc.body, &got); rec.Code != http.StatusBadRequest || got.Fields[tc.field] == "" {
			t.Errorf("%s %+v: %d %s, want a %s error", tc.path, tc.body, rec.Code, rec.Body, tc.field)
		}
	}

	okBot.LoginPaths = []string{"/login", "/login", " /wp-login.php "}
	okBot.BreachAction, okBot.BreachFields = "block", []string{"pw, password"}
	for _, tc := range []struct {
		path string
		body any
	}{
		{"/bot", okBot},
		{"/gate", okGate},
		{"/gate", map[string]any{"maintenance": true, "message": "Back soon", "start": "2026-12-01T10:00"}},
		{"/uploads", svcUploads{LargeJS: true, MultipartMB: 64, MalwareScan: "log", StreamPaths: "POST /api/assets\r\nput /api/assets/metadata\n"}},
	} {
		if rec := env.doJSON(env.session, http.MethodPut, svc+tc.path, tc.body, nil); rec.Code != http.StatusNoContent {
			t.Fatalf("%s: %d %s", tc.path, rec.Code, rec.Body)
		}
	}
	s := env.services(t, env.session)[0]
	if b := s.Bot; b.Mode != "always" || b.AI["training"] != "block" || len(b.LoginPaths) != 2 || b.BreachAction != "block" || len(b.BreachFields) != 2 {
		t.Errorf("bot = %+v", b)
	}
	if g := s.Gate; !g.Maintenance || g.Message != "Back soon" || g.Start != "2026-12-01T10:00" || g.Bypass == "" || g.WaitingRoom {
		t.Errorf("gate = %+v", g)
	}
	if s.Uploads != (svcUploads{true, 64, "log", "POST /api/assets\nput /api/assets/metadata"}) {
		t.Errorf("uploads = %+v", s.Uploads)
	}
	token := s.Gate.Bypass
	env.doJSON(env.session, http.MethodPut, svc+"/gate", map[string]any{"maintenance": true}, nil)
	if got := env.services(t, env.session)[0].Gate.Bypass; got != token {
		t.Error("a save without new_bypass changed the token")
	}
	env.doJSON(env.session, http.MethodPut, svc+"/gate", map[string]any{"maintenance": true, "new_bypass": true}, nil)
	if got := env.services(t, env.session)[0].Gate.Bypass; got == token || got == "" {
		t.Error("new_bypass kept the token")
	}
	if got := env.services(t, env.sessionAs(storage.RoleViewer))[0].Gate.Bypass; got != "" {
		t.Errorf("viewer sees the bypass token %q", got)
	}
}

func TestServicesJSONRequestChecks(t *testing.T) {
	env := newAdminEnv(t)
	if err := env.db.AddService("api", "api.example.com", "", env.backend.URL, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := env.h.registry.Reload(env.db); err != nil {
		t.Fatal(err)
	}
	id := env.services(t, env.session)[0].ID
	if _, err := env.db.AddCSPScript(id, storage.CSPScript{Origin: "https://cdn.example.com", Page: "/", FirstSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	svc := "/admin/api/services/" + itoa(id)
	const spec = "openapi: 3.0.3\npaths:\n  /users/{id}:\n    get: {}"

	for _, tc := range []struct {
		path  string
		body  any
		field string
	}{
		{"/schema", svcSchema{"enforce", "{nope"}, "schema"},
		{"/openapi", svcOpenAPI{"enforce", "not: [a spec"}, "spec"},
		{"/mcp", svcMCP{Mode: "enforce", Path: "mcp"}, "path"},
		{"/graphql", svcGraphQL{Mode: "enforce", Path: "graphql"}, "path"},
		{"/graphql", svcGraphQL{Mode: "log", Path: "/graphql", MaxDepth: -1}, "max_depth"},
		{"/graphql", svcGraphQL{Mode: "log", Path: "/graphql", MaxFields: 100001}, "max_fields"},
		{"/mcp", svcMCP{Mode: "log", Path: "/mcp", Origins: []string{"app.example.com"}}, "origins"},
		{"/jwt", svcJWT{Mode: "always"}, "mode"},
		{"/csp", svcCSP{Mode: "report", Policy: "script-src 'self'; report-uri /x"}, "policy"},
		{"/cookies", svcCookies{true, []string{"ok, bad;name"}}, "exempt"},
		{"/policy", svcPolicy{Mode: "enforce", Methods: []string{"GET", "G3T"}}, "methods"},
		{"/policy", svcPolicy{Mode: "enforce", ContentTypes: []string{"json"}}, "content_types"},
		{"/policy", svcPolicy{Mode: "log", MaxBodyKiB: -1}, "max_body_kib"},
		{"/responses", map[string]string{"mode": "redact"}, "mode"},
		{"/stuffing", svcStuffing{Mode: "block"}, "mode"},
		{"/websocket", svcWebSocket{Mode: "block"}, "mode"},
		{"/mqtt", svcMQTT{Broker: "http://broker:1883", MaxPacketKiB: 256}, "broker"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker", MaxPacketKiB: 256}, "broker"},
		{"/mqtt", svcMQTT{Broker: "tcp://user:pw@broker:1883", MaxPacketKiB: 256}, "broker"},
		{"/mqtt", svcMQTT{Broker: "tcp://169.254.169.254:1883", MaxPacketKiB: 256}, "broker"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883"}, "max_packet_kib"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, KeepAliveMin: 60, KeepAliveMax: 30}, "keepalive_max"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, ConnectPerMin: -1}, "connect_per_min"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, MaxQoS: 3}, "max_qos"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, Identity: "cert"}, "identity"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, Identity: "psk"}, "identity"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, ClientIDs: []string{"a b"}}, "client_ids"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, RetainTopics: []string{"a/#/b"}}, "retain_topics"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, ACLOn: true, ACL: "allow write a"}, "acl"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, PubPerSec: -1}, "pub_per_sec"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, SchemaMode: "block"}, "schema_mode"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, PayloadRules: []mqtt.PayloadRule{{Filter: "a/#/b"}}}, "payload_rules"},
		{"/mqtt", svcMQTT{Broker: "tcp://broker:1883", MaxPacketKiB: 256, PayloadRules: []mqtt.PayloadRule{{Filter: "a", Schema: "{"}}}, "payload_rules"},
		{"/websocket", svcWebSocket{Mode: "log"}, "max_message_kib"},
		{"/websocket", svcWebSocket{Mode: "log", MaxMessageKiB: 16385}, "max_message_kib"},
		{"/websocket", svcWebSocket{Mode: "log", CRS: true}, "max_message_kib"},
		{"/websocket", svcWebSocket{Mode: "log", MaxMessageKiB: 2048, CRS: true}, "max_message_kib"},
		{"/websocket", svcWebSocket{Mode: "log", PerSecond: -1}, "per_second"},
		{"/sequence", svcSequence{Mode: "block", Rules: "POST /a requires GET /b within 1m"}, "mode"},
		{"/sequence", svcSequence{Mode: "log"}, "rules"},
		{"/sequence", svcSequence{Mode: "enforce", Rules: "POST /a requires GET /b"}, "rules"},
		{"/stuffing", svcStuffing{Mode: "log", UserFields: []string{"user;name"}, FailStatus: []int{401}, UserLimit: 5, WindowMins: 10}, "user_fields"},
		{"/stuffing", svcStuffing{Mode: "log", FailStatus: []int{99}, UserLimit: 5, WindowMins: 10}, "fail_status"},
		{"/stuffing", svcStuffing{Mode: "log", UserLimit: 5, WindowMins: 10}, "fail_status"},
		{"/stuffing", svcStuffing{Mode: "log", FailLocation: "/a\nb", UserLimit: 5, WindowMins: 10}, "fail_location"},
		{"/stuffing", svcStuffing{Mode: "log", FailStatus: []int{401}, WindowMins: 10}, "user_limit"},
		{"/stuffing", svcStuffing{Mode: "log", FailStatus: []int{401}, UserLimit: 5}, "window_mins"},
	} {
		var got jsonError
		if rec := env.doJSON(env.session, http.MethodPut, svc+tc.path, tc.body, &got); rec.Code != http.StatusBadRequest || got.Fields[tc.field] == "" {
			t.Errorf("%s %+v: %d %s, want a %s error", tc.path, tc.body, rec.Code, rec.Body, tc.field)
		}
	}
	for path, body := range map[string]any{
		"/jwt":    svcJWT{Mode: "enforce"}, // no key or JWKS URL
		"/policy": svcPolicy{Mode: "enforce"},
	} {
		if rec := env.doJSON(env.session, http.MethodPut, svc+path, body, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s %+v: %d, want 400", path, body, rec.Code)
		}
	}

	if g := env.services(t, env.session)[0].GraphQL; g != graphQLDefaults {
		t.Errorf("graphql before any save = %+v, want the defaults", g)
	}
	if st := env.services(t, env.session)[0].Stuffing; !reflect.DeepEqual(st, stuffingDefaults) {
		t.Errorf("stuffing before any save = %+v, want the defaults", st)
	}
	if m := env.services(t, env.session)[0].MQTT; !reflect.DeepEqual(m, mqttDefaults) {
		t.Errorf("mqtt before any save = %+v, want the defaults", m)
	}
	if w := env.services(t, env.session)[0].WebSocket; w != webSocketDefaults {
		t.Errorf("websocket before any save = %+v, want the defaults", w)
	}
	for _, tc := range []struct {
		path string
		body any
	}{
		{"/schema", svcSchema{"log", `{"type": "object"}`}},
		{"/openapi", svcOpenAPI{"enforce", spec}},
		{"/mcp", svcMCP{Mode: "enforce", Path: "/mcp", Origins: []string{"https://app.example.com"}, Methods: []string{"initialize", "tools/call"}, Tools: []string{"search"}}},
		{"/graphql", svcGraphQL{Mode: "enforce", Path: " /graphql ", MaxDepth: 8, MaxBatch: 0, Introspection: true}},
		{"/csp", svcCSP{Mode: "enforce", Approved: []string{"https://cdn.example.com", "https://evil.example.com"}}},
		{"/cookies", svcCookies{true, []string{"csrftoken, theme"}}},
		{"/policy", svcPolicy{Mode: "enforce", Methods: []string{"get", "post"}, ContentTypes: []string{"application/json"}, MaxBodyKiB: 1024}},
		{"/responses", map[string]string{"mode": "block"}},
		{"/websocket", svcWebSocket{Mode: "enforce", MaxMessageKiB: 256, PerSecond: 20, CRS: true}},
		{"/mqtt", svcMQTT{" tls://Broker.internal:8883/ ", true, 30, 128, 10, 600, 20, "", []string{"sensor-*", "pump-?"}, true, " allow pub devices/%c/#\n", []string{"devices/+/status"}, 1, 6, 10,
			5, 64, []mqtt.PayloadRule{{Filter: " devices/%c/temp ", MaxKiB: 4, Schema: ` {"type":"object"} `}}, "enforce"}},
		{"/sequence", svcSequence{Mode: "enforce", Rules: "POST /confirm requires GET /cart within 10m"}},
		{"/stuffing", svcStuffing{Mode: "enforce", UserFields: []string{"email login"}, FailStatus: []int{401}, FailLocation: " /login?error ", UserLimit: 5, WindowMins: 15}},
	} {
		if rec := env.doJSON(env.session, http.MethodPut, svc+tc.path, tc.body, nil); rec.Code != http.StatusNoContent {
			t.Fatalf("%s: %d %s", tc.path, rec.Code, rec.Body)
		}
	}
	s := env.services(t, env.session)[0]
	if s.Schema != (svcSchema{"log", `{"type": "object"}`}) || s.OpenAPIMode != "enforce" {
		t.Errorf("schema = %+v, openapi %q", s.Schema, s.OpenAPIMode)
	}
	if m := s.MCP; m.Mode != "enforce" || m.Path != "/mcp" || len(m.Methods) != 2 || len(m.Tools) != 1 {
		t.Errorf("mcp = %+v", m)
	}
	if g := s.GraphQL; g != (svcGraphQL{Mode: "enforce", Path: "/graphql", MaxDepth: 8, Introspection: true}) {
		t.Errorf("graphql = %+v", g)
	}
	if c := s.CSP; c.Mode != "enforce" || c.Policy != defaultCSP || len(c.Approved) != 1 || c.Approved[0] != "https://cdn.example.com" {
		t.Errorf("csp = %+v (an approval outside the inventory must be dropped)", c)
	}
	if c := s.Cookies; !c.Enabled || len(c.Exempt) != 2 {
		t.Errorf("cookies = %+v", c)
	}
	if p := s.Policy; p.Mode != "enforce" || p.Methods[0] != "GET" || p.MaxBodyKiB != 1024 {
		t.Errorf("policy = %+v", p)
	}
	if st := s.Stuffing; !reflect.DeepEqual(st, svcStuffing{"enforce", []string{"email", "login"}, []int{401}, "/login?error", 5, 0, 15}) {
		t.Errorf("stuffing = %+v", st)
	}
	if q := s.Sequence; q != (svcSequence{"enforce", "POST /confirm requires GET /cart within 10m"}) {
		t.Errorf("sequence = %+v", q)
	}
	if m := s.MQTT; !reflect.DeepEqual(m, svcMQTT{"tls://Broker.internal:8883", true, 30, 128, 10, 600, 20, "", []string{"sensor-*", "pump-?"}, true, "allow pub devices/%c/#", []string{"devices/+/status"}, 1, 6, 10,
		5, 64, []mqtt.PayloadRule{{Filter: "devices/%c/temp", MaxKiB: 4, Schema: `{"type":"object"}`}}, "enforce"}) {
		t.Errorf("mqtt = %+v", m)
	}
	if w := s.WebSocket; w != (svcWebSocket{"enforce", 256, 20, true}) {
		t.Errorf("websocket = %+v", w)
	}
	if s.Responses != "block" {
		t.Errorf("responses = %q", s.Responses)
	}
	viewer := env.sessionAs(storage.RoleViewer)
	var o svcOpenAPI
	if rec := env.doJSON(viewer, http.MethodGet, svc+"/openapi", nil, &o); rec.Code != http.StatusOK || o != (svcOpenAPI{"enforce", spec}) {
		t.Errorf("openapi read: %d %+v", rec.Code, o)
	}

	// Off keeps the approvals for next time.
	env.doJSON(env.session, http.MethodPut, svc+"/csp", svcCSP{Mode: "off"}, nil)
	if c := env.services(t, env.session)[0].CSP; c.Mode != "off" || len(c.Approved) != 1 {
		t.Errorf("csp off = %+v", c)
	}
	if rec := env.doJSON(viewer, http.MethodPut, svc+"/responses", map[string]string{"mode": ""}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("viewer write: %d", rec.Code)
	}
}

// many is n distinct values from format and their index.
func many(n int, format string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(format, i)
	}
	return out
}

// TestServiceEndpoints: endpoint discovery's switch, list, draft and clear
// (issue #398).
func TestServiceEndpoints(t *testing.T) {
	env := newAdminEnv(t)
	id := env.seedService("api", "api.example.com").ID
	svc := "/admin/api/services/" + itoa(id)
	if rec := env.doJSON(env.session, http.MethodPut, svc+"/api-learn", map[string]bool{"enabled": true}, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("switch on: %d %s", rec.Code, rec.Body)
	}
	if !env.services(t, env.session)[0].APILearn {
		t.Error("api_learn not on")
	}
	old := time.Now().AddDate(0, 0, -30)
	if _, err := env.db.RecordAPIEndpoints([]storage.APIEndpoint{
		{ServiceID: id, Method: "GET", Path: "/users/{id}", FirstSeen: old, LastSeen: old, Hits: 3},
		{ServiceID: id, Method: "POST", Path: "/users", ContentTypes: []string{"application/json"}, FirstSeen: time.Now(), LastSeen: time.Now(), Hits: 1},
	}, 10); err != nil {
		t.Fatal(err)
	}
	viewer := env.sessionAs(storage.RoleViewer)
	var got struct {
		Endpoints []endpointJSON `json:"endpoints"`
	}
	if rec := env.doJSON(viewer, http.MethodGet, svc+"/endpoints", nil, &got); rec.Code != http.StatusOK || len(got.Endpoints) != 2 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if e := got.Endpoints; e[0].Path != "/users" || !e[0].New || e[1].New || e[1].Hits != 3 || e[0].ContentTypes[0] != "application/json" {
		t.Errorf("endpoints = %+v", e)
	}
	rec := env.doJSON(viewer, http.MethodGet, svc+"/endpoints/openapi", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("draft: %d %v", rec.Code, rec.Header())
	}
	if err := waf.ValidateOpenAPI(rec.Body.String()); err != nil {
		t.Errorf("draft does not load: %v", err)
	}
	if rec := env.doJSON(viewer, http.MethodDelete, svc+"/endpoints", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("viewer clear: %d", rec.Code)
	}
	if rec := env.doJSON(env.session, http.MethodDelete, svc+"/endpoints", nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("clear: %d", rec.Code)
	}
	if eps, _ := env.db.ListAPIEndpoints(id); len(eps) != 0 {
		t.Errorf("after clear %v", eps)
	}
	env.doJSON(env.session, http.MethodPut, svc+"/api-learn", map[string]bool{"enabled": false}, nil)
	if env.services(t, env.session)[0].APILearn {
		t.Error("api_learn not off")
	}
}

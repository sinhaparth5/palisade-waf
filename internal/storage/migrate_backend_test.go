package storage

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestMigrateConfigInto fills every config table in a source DB, copies it
// into a fresh target and checks row counts, preserved primary keys, and
// that the target's AUTOINCREMENT keeps working for a normal insert after.
func TestMigrateConfigInto(t *testing.T) {
	source, err := Open(filepath.Join(t.TempDir(), "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	certID, err := source.AddCertificate("cert1", "example.com", "", "/c", "/k")
	if err != nil {
		t.Fatal(err)
	}
	if err := source.AddService("svc1", "svc1.example.com", "", "http://127.0.0.1:9000", 5, 10); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceCache(1, true); err != nil {
		t.Fatal(err)
	}
	gateEnd := time.Date(2030, 1, 2, 3, 4, 0, 0, time.UTC)
	if err := source.SetServiceGate(1, ServiceGate{Maintenance: true, MaintMsg: "back soon", MaintEnd: gateEnd, BypassToken: "tok",
		WaitingRoom: true, MaxActive: 50, IdleSecs: 600, Crawlers: "bypass"}); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceLargeJSUploads(1, true); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceMTLS(1, ServiceMTLS{Mode: "required", CAPath: "certs/services/a/client-ca.pem"}); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceMCP(1, ServiceMCP{Mode: "enforce", Path: "/mcp", Tools: "search"}); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceGraphQL(1, ServiceGraphQL{Mode: "enforce", Path: "/graphql", MaxDepth: 10, Introspection: true}); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceRateRules(1, "POST /login 5/m 5"); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceBackendCA(1, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceJWT(1, ServiceJWT{Mode: "enforce", JWKSURL: "https://idp.example/jwks", Prefixes: "/api"}); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceCSP(1, "script-src 'self'"); err != nil {
		t.Fatal(err)
	}
	if err := source.SetCSPEnforcement(1, CSPEnforcement{Enforce: true, Approved: []string{"https://cdn.example", "inline"}}); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceCookiePolicy(1, true, []string{"csrf_js", "theme"}); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceRequestPolicy(1, RequestPolicy{Mode: "enforce", Methods: []string{"GET", "POST"}, ContentTypes: []string{"application/json"}, MaxBodyKiB: 1024}); err != nil {
		t.Fatal(err)
	}
	stuffing := Stuffing{Mode: "enforce", UserFields: []string{"email"}, FailStatus: []int{401, 403}, FailLocation: "/login?error", UserLimit: 5, ServiceLimit: 100, WindowMins: 10}
	if err := source.SetServiceStuffing(1, stuffing); err != nil {
		t.Fatal(err)
	}
	seq := Sequence{Mode: "enforce", Rules: "POST /confirm requires GET /cart within 10m"}
	if err := source.SetServiceSequence(1, seq); err != nil {
		t.Fatal(err)
	}
	ws := WebSocket{Mode: "enforce", MaxMessageKiB: 64, PerSecond: 20, CRS: true}
	if err := source.SetServiceWebSocket(1, ws); err != nil {
		t.Fatal(err)
	}
	mq := MQTT{Broker: "tls://broker:8883", Default: true, ConnectPerMin: 30, MaxPacketKiB: 256, KeepAliveMin: 10, KeepAliveMax: 600, MaxInflight: 50,
		Identity: "cert", ClientIDs: "sensor-*", ACLOn: true, ACL: "allow pub devices/%c/#", RetainTopics: "devices/+/status", MaxQoS: 1, MaxLevels: 8, MaxSubs: 20,
		PubPerSec: 5, PubKiBPerSec: 64, PayloadRules: `[{"filter":"devices/+/t","max_kib":4,"schema":""}]`, SchemaMode: "log"}
	if err := source.SetServiceMQTT(1, mq); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceAPILearn(1, true); err != nil {
		t.Fatal(err)
	}
	if _, err := source.AddCSPScript(1, CSPScript{Origin: "https://cdn.example.com", Page: "/", FirstSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := source.SetServiceOpenAPI(1, "openapi: 3.0.3", "log"); err != nil {
		t.Fatal(err)
	}
	if err := source.AddIPRuleWithNote("", "203.0.113.5", "block", "test note"); err != nil {
		t.Fatal(err)
	}
	if err := source.AddGeoRule("", "ZZ", "block"); err != nil {
		t.Fatal(err)
	}
	if _, err := source.CreateAPIKey("key1", "cwaf_abc", "somehash", true); err != nil {
		t.Fatal(err)
	}
	if err := source.SeedAdmin("owner@example.com", "owner-password"); err != nil {
		t.Fatal(err)
	}
	if err := source.CreateSSOInvite("sso@example.com", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if u, err := source.AcceptSSOInvite("sso@example.com", "https://idp.example", "sub-1"); err != nil || u == nil {
		t.Fatalf("accept invite = %+v, %v", u, err)
	}
	if err := source.DisableWAFRule(942100, "false positive"); err != nil {
		t.Fatal(err)
	}
	if err := source.DisableWAFRuleForService("svc1", 942200, "svc-specific"); err != nil {
		t.Fatal(err)
	}
	if err := source.SaveWAFCustomRule(WAFCustomRule{ServiceName: "svc1", Rule: `SecAction "id:1000001,pass"`, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := source.AddThreatIntelSource("Test list", "https://example.com/list.txt", 24); err != nil {
		t.Fatal(err)
	}
	if err := source.ReplaceThreatIntelIPs(1, []string{"1.1.1.1", "2.2.2.2"}); err != nil {
		t.Fatal(err)
	}
	if err := source.SetWebhookConfig(WebhookConfig{
		URL: "https://hooks.example.com", Secret: "whsecret", Enabled: true, Events: "blocked", DestinationType: "slack",
	}); err != nil {
		t.Fatal(err)
	}
	if err := source.UpsertIPThreatScore(IPThreatScore{IP: "203.0.113.5", Total: 42, AutobanScore: 10, UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := source.BumpJA4Reputation("t13d1516h2_abcdef", true); err != nil {
		t.Fatal(err)
	}

	target := openTestDB(t)
	report, err := source.migrateConfigInto(target)
	if err != nil {
		t.Fatalf("migrateConfigInto: %v (partial report: %+v)", err, report)
	}
	for _, tr := range report.Tables {
		if tr.Rows == 0 {
			t.Errorf("table %s migrated 0 rows, want at least 1", tr.Table)
		}
	}
	if report.TotalRows == 0 {
		t.Fatal("expected some rows to migrate")
	}

	svcs, err := target.ListServices()
	if err != nil || len(svcs) != 1 || svcs[0].Name != "svc1" || !svcs[0].CacheEnabled || !svcs[0].AllowLargeJSUploads {
		t.Errorf("target services = %+v, %v", svcs, err)
	}
	rules, err := target.ListIPRules()
	if err != nil || len(rules) != 1 || rules[0].Note != "test note" {
		t.Errorf("target ip_rules = %+v, %v", rules, err)
	}
	keys, err := target.ListAPIKeys()
	if err != nil || len(keys) != 1 || keys[0].Name != "key1" || !keys[0].ReadOnly {
		t.Errorf("target api_keys = %+v, %v", keys, err)
	}
	if u, err := target.CheckAdminLogin("owner@example.com", "owner-password"); err != nil || u == nil || u.Role != RoleOwner {
		t.Errorf("target owner login = %+v, %v", u, err)
	}
	wh, err := target.GetWebhookConfig()
	if err != nil || wh.URL != "https://hooks.example.com" || wh.Secret != "whsecret" {
		t.Errorf("target webhook_config = %+v, %v", wh, err)
	}
	score, ok, err := target.GetIPThreatScore("203.0.113.5")
	if err != nil || !ok || score.Total != 42 {
		t.Errorf("target ip_threat_scores = %+v, %v, %v", score, ok, err)
	}
	certs, err := target.ListCertificates()
	if err != nil || len(certs) != 1 || certs[0].ID != certID {
		t.Errorf("target certificates = %+v, want id=%d, %v", certs, certID, err)
	}

	// A normal (non-migrated, auto-assigned-id) insert after the migration
	// must still work — proves preserving explicit ids during migration
	// didn't desynchronize the target's auto-increment/identity sequence.
	if err := target.AddGeoRule("", "PM", "block"); err != nil {
		t.Errorf("normal insert after migration failed (sequence may be broken): %v", err)
	}
	if gates, _ := target.ListServiceGates(); !gates[1].MaintEnd.Equal(gateEnd) || gates[1].MaxActive != 50 || gates[1].BypassToken != "tok" {
		t.Errorf("service gate not migrated: %+v", gates[1])
	}
	if g, _ := target.ListServiceGraphQL(); g[1] != (ServiceGraphQL{Mode: "enforce", Path: "/graphql", MaxDepth: 10, Introspection: true}) {
		t.Errorf("GraphQL guard not migrated: %+v", g[1])
	}
	if st, _ := target.ListServiceStuffing(); !reflect.DeepEqual(st[1], stuffing) {
		t.Errorf("stuffing settings not migrated: %+v", st[1])
	}
	if q, _ := target.ListServiceSequence(); q[1] != seq {
		t.Errorf("sequence rules not migrated: %+v", q[1])
	}
	if w, _ := target.ListServiceWebSocket(); w[1] != ws {
		t.Errorf("WebSocket settings not migrated: %+v", w[1])
	}
	if m, _ := target.ListServiceMQTT(); m[1] != mq {
		t.Errorf("MQTT settings not migrated: %+v", m[1])
	}
	if l, _ := target.ListServiceAPILearn(); !l[1] {
		t.Errorf("endpoint discovery switch not migrated")
	}
	if u, _ := target.SSOUser("https://idp.example", "sub-1"); u == nil || u.Email != "sso@example.com" {
		t.Errorf("SSO identity not migrated: %+v", u)
	}
	if _, err := target.CreateAdminUser("second@example.com", "second-password", RoleViewer); err != nil {
		t.Errorf("new user after migration failed (sequence may be broken): %v", err)
	}
}

// TestMigrateConfigIntoSourceErrors: a config table the source can't read
// stops the migration with that table's name, rather than reporting a
// partial copy as success.
func TestMigrateConfigIntoSourceErrors(t *testing.T) {
	for _, step := range configSteps {
		t.Run(step.table, func(t *testing.T) {
			source, err := Open(filepath.Join(t.TempDir(), "source.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			if _, err := source.exec(`DROP TABLE ` + step.table); err != nil {
				t.Fatal(err)
			}
			_, err = source.migrateConfigInto(openTestDB(t))
			// Steps that read through a shared List (csp_approved and
			// service_csp_enforce) may fail one step early; the table is
			// still named in the error.
			if err == nil || !strings.Contains(err.Error(), step.table) {
				t.Errorf("err = %v, want a failure naming %s", err, step.table)
			}
		})
	}
}

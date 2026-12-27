package proxy_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"palisade/internal/proxy"
	"palisade/internal/security/mqtt"
	"palisade/internal/storage"
)

// mqttClient is a raw connection the tests drive packet by packet.
type mqttClient struct {
	t *testing.T
	net.Conn
}

func (c mqttClient) send(p ...[]byte) {
	for _, b := range p {
		if _, err := c.Write(b); err != nil {
			c.t.Fatal(err)
		}
	}
}

// expect reads exactly want next.
func (c mqttClient) expect(want []byte) {
	c.t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		c.t.Fatalf("read %x, %v; want %x", got, err, want)
	}
}

func mqttServe(t *testing.T, h *proxy.Handler, conf *tls.Config) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := h.NewMQTTServer(ln, conf)
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func nextLog(t *testing.T, logs chan storage.RequestLog) storage.RequestLog {
	t.Helper()
	select {
	case l := <-logs:
		return l
	case <-time.After(3 * time.Second):
		t.Fatal("nothing logged")
	}
	return storage.RequestLog{}
}

// TestMQTTTopicRules (issue #407): client id patterns, the deny-by-default
// ACL, retain, QoS, levels and subscription limits, each refusal answered
// as the broker would and logged once.
func TestMQTTTopicRules(t *testing.T) {
	backend := httptest.NewServer(http.NotFoundHandler())
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 100)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	if err := db.SetServiceMQTT(reg.List()[0].ID, storage.MQTT{
		Broker: fakeBroker(t), Default: true, MaxPacketKiB: 1, ClientIDs: "dev-*",
		ACLOn: true, ACL: "allow pub devices/%c/#\nallow sub devices/%c/cmd/#", RetainTopics: "devices/%c/status",
		MaxQoS: 1, MaxLevels: 4, MaxSubs: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	addr := mqttServe(t, h, nil)
	dial := func() mqttClient {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return mqttClient{t, c}
	}
	expectLog := func(action, query string) {
		t.Helper()
		if l := nextLog(t, logs); l.Action != action || l.Query != query {
			t.Fatalf("logged %s %q, want %s %q", l.Action, l.Query, action, query)
		}
	}

	c := dial()
	c.send(mqttConnect("pump-1", 60))
	c.expect([]byte{0x20, 2, 0, mqtt.V3BadClientID})
	expectLog("mqtt_refused:client_id", "client_id=pump-1")

	c = dial()
	c.send(mqttConnect("dev-1", 60))
	c.expect([]byte{0x20, 2, 0, 0})
	expectLog("mqtt_connect", "client_id=dev-1")
	pub := func(flags byte, topic string, id byte) []byte {
		if flags&6 == 0 {
			return mqttPkt(mqtt.PUBLISH, flags, mqttStr(topic), []byte("x"))
		}
		return mqttPkt(mqtt.PUBLISH, flags, mqttStr(topic), []byte{0, id}, []byte("x"))
	}
	own := pub(0, "devices/dev-1/t", 0)

	// A refused publish never reaches the broker: the next allowed one is
	// the first echo back.
	c.send(pub(0, "devices/dev-2/t", 0), own)
	c.expect(own)
	expectLog("mqtt_acl:pub", "client_id=dev-1&topic=devices%2Fdev-2%2Ft")
	c.send(pub(2, "other/t", 5)) // QoS 1 in 3.1.1: acknowledged and dropped, logged once already
	c.expect([]byte{0x40, 2, 0, 5})
	c.send(pub(4, "devices/dev-1/t", 6)) // QoS 2 over the max: PUBREC, then PUBCOMP for its PUBREL
	c.expect([]byte{0x50, 2, 0, 6})
	expectLog("mqtt_acl:qos", "client_id=dev-1&topic=devices%2Fdev-1%2Ft")
	c.send(mqttPkt(mqtt.PUBREL, 2, []byte{0, 6}))
	c.expect([]byte{0x70, 2, 0, 6})
	c.send(pub(1, "devices/dev-1/t", 0), pub(1, "devices/dev-1/status", 0))
	c.expect(pub(1, "devices/dev-1/status", 0))
	expectLog("mqtt_acl:retain", "client_id=dev-1&topic=devices%2Fdev-1%2Ft")
	c.send(pub(0, "devices/dev-1/a/b/c", 0), own)
	c.expect(own)
	expectLog("mqtt_acl:levels", "client_id=dev-1&topic=devices%2Fdev-1%2Fa%2Fb%2Fc")

	sub := func(id byte, filter string, qos byte) []byte {
		return mqttPkt(mqtt.SUBSCRIBE, 2, []byte{0, id}, mqttStr(filter), []byte{qos})
	}
	c.send(sub(7, "#", 0))
	c.expect([]byte{0x90, 3, 0, 7, 0x80})
	expectLog("mqtt_acl:sub", "client_id=dev-1&topic=%23")
	c.send(sub(8, "devices/dev-1/cmd/#", 2)) // QoS lowered to the max
	c.expect([]byte{0x90, 3, 0, 8, 1})
	c.send(sub(9, "devices/dev-1/cmd/x", 0))
	c.expect([]byte{0x90, 3, 0, 9, 0x80})
	expectLog("mqtt_acl:subs", "client_id=dev-1&topic=devices%2Fdev-1%2Fcmd%2Fx")

	// MQTT 5 refuses with a reason code.
	c = dial()
	c.send(mqttPkt(mqtt.CONNECT, 0, mqttStr("MQTT"), []byte{5, 2, 0, 60, 0}, mqttStr("dev-5")))
	c.expect([]byte{0x20, 2, 0, 0})
	expectLog("mqtt_connect", "client_id=dev-5")
	c.send(mqttPkt(mqtt.PUBLISH, 2, mqttStr("other/t"), []byte{0, 3, 0}, []byte("x")))
	c.expect([]byte{0x40, 3, 0, 3, mqtt.V5NotAuthorized})
	expectLog("mqtt_acl:pub", "client_id=dev-5&topic=other%2Ft")
}

// TestMQTTClientCert (issue #407): with identity "cert" the CONNECT's client
// id must be a name on the verified client certificate.
func TestMQTTClientCert(t *testing.T) {
	backend := httptest.NewTLSServer(http.NotFoundHandler())
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 100)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	if err := db.AddService("devices", "mq.example", "", backend.URL, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	var id int
	for _, s := range reg.List() {
		if s.Host == "mq.example" {
			id = s.ID
		}
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "devices CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	devKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	devDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "dev-1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca, &devKey.PublicKey, caKey)
	devCert := tls.Certificate{Certificate: [][]byte{devDER}, PrivateKey: devKey}

	if err := db.SetServiceMTLS(id, storage.ServiceMTLS{Mode: "required", CAPath: caPath}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetServiceMQTT(id, storage.MQTT{Broker: fakeBroker(t), MaxPacketKiB: 1, MaxQoS: 2, Identity: "cert"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	conf := backend.TLS.Clone()
	conf.NextProtos = nil
	conf.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if c := reg.MTLSConfig(conf, hello.ServerName); c != nil {
			return c, nil
		}
		return nil, nil
	}
	addr := mqttServe(t, h, conf)

	for _, tc := range []struct {
		name     string
		cert     bool
		clientID string
		reply    byte
		action   string
	}{
		{"cert names the client", true, "dev-1", 0, "mqtt_connect"},
		{"another client id", true, "dev-2", mqtt.V3BadClientID, "mqtt_refused:client_id"},
		{"no cert", false, "dev-1", mqtt.V3NotAuthorized, "mqtt_refused:identity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc := &tls.Config{ServerName: "MQ.example", InsecureSkipVerify: true} //nolint:gosec // test cert
			if tc.cert {
				cc.Certificates = []tls.Certificate{devCert}
			}
			conn, err := tls.Dial("tcp", addr, cc)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			c := mqttClient{t, conn}
			c.send(mqttConnect(tc.clientID, 60))
			c.expect([]byte{0x20, 2, 0, tc.reply})
			if l := nextLog(t, logs); l.Action != tc.action || l.AppName != "devices" {
				t.Fatalf("logged %+v", l)
			}
		})
	}
}

// TestMQTTPayloadRules (issue #408): payload size and schema per topic and
// the publish rate, refused with MQTT 5 reason codes; a schema in log mode
// passes and logs once.
func TestMQTTPayloadRules(t *testing.T) {
	backend := httptest.NewServer(http.NotFoundHandler())
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 100)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	broker := fakeBroker(t)
	id := reg.List()[0].ID
	configure := func(mode string) {
		if err := db.SetServiceMQTT(id, storage.MQTT{
			Broker: broker, Default: true, MaxPacketKiB: 4, MaxQoS: 2, PubPerSec: 2, SchemaMode: mode,
			PayloadRules: `[{"filter":"devices/%c/temp","max_kib":1,"schema":"{\"type\":\"object\",\"required\":[\"c\"]}"}]`,
		}); err != nil {
			t.Fatal(err)
		}
		if err := reg.Reload(db); err != nil {
			t.Fatal(err)
		}
	}
	configure("enforce")
	addr := mqttServe(t, h, nil)
	connect := func() mqttClient {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		c := mqttClient{t, conn}
		c.send(mqttPkt(mqtt.CONNECT, 0, mqttStr("MQTT"), []byte{5, 0xc2, 0, 60, 0}, mqttStr("d1"), mqttStr("alice"), mqttStr("pw")))
		c.expect([]byte{0x20, 2, 0, 0})
		if l := nextLog(t, logs); l.Action != "mqtt_connect" || l.Query != "client_id=d1&username=alice" {
			t.Fatalf("logged %+v", l)
		}
		return c
	}
	expectLog := func(status int, action string) {
		t.Helper()
		if l := nextLog(t, logs); l.Status != status || l.Action != action || l.Query != "client_id=d1&username=alice&topic=devices%2Fd1%2Ftemp" {
			t.Fatalf("logged %d %s %q, want %d %s", l.Status, l.Action, l.Query, status, action)
		}
	}
	pub0 := func(payload string) []byte {
		return mqttPkt(mqtt.PUBLISH, 0, mqttStr("devices/d1/temp"), []byte{0}, []byte(payload))
	}
	pub1 := func(id byte, payload string) []byte {
		return mqttPkt(mqtt.PUBLISH, 2, mqttStr("devices/d1/temp"), []byte{0, id, 0}, []byte(payload))
	}

	c := connect()
	c.send(pub0(`{"c":1}`))
	c.expect(pub0(`{"c":1}`))
	if st := mqttStatsFor(t, "test-svc"); st.Clients != 1 {
		t.Fatalf("stats %+v", st)
	}
	c.send(pub1(3, `{"x":1}`))
	c.expect([]byte{0x40, 3, 0, 3, mqtt.V5PayloadInvalid})
	expectLog(403, "mqtt_acl:schema")
	c.send(pub1(4, string(bytes.Repeat([]byte("a"), 1025))))
	c.expect([]byte{0x40, 3, 0, 4, mqtt.V5PayloadInvalid})
	expectLog(403, "mqtt_acl:size")
	c.send(pub0(`{"c":2}`)) // the second of two per second, then one over
	c.expect(pub0(`{"c":2}`))
	c.send(pub1(5, `{"c":3}`))
	c.expect([]byte{0x40, 3, 0, 5, mqtt.V5QuotaExceeded})
	expectLog(429, "mqtt_acl:rate")

	configure("log")
	c = connect()
	c.send(pub0(`[]`), pub0(`"also bad"`))
	c.expect(pub0(`[]`))
	c.expect(pub0(`"also bad"`))
	expectLog(200, "mqtt_acl:schema:log")
	select {
	case l := <-logs:
		t.Fatalf("logged twice: %+v", l)
	case <-time.After(100 * time.Millisecond):
	}
}

func mqttStatsFor(t *testing.T, service string) proxy.MQTTServiceStats {
	t.Helper()
	for _, s := range proxy.MQTTStats() {
		if s.Service == service {
			return s
		}
	}
	t.Fatalf("no stats for %s in %+v", service, proxy.MQTTStats())
	return proxy.MQTTServiceStats{}
}

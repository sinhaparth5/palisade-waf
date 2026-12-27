package proxy_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"palisade/internal/proxy"
	"palisade/internal/security/mqtt"
	"palisade/internal/storage"
)

// mqttPkt builds a packet; mqttStr is a length-prefixed string.
func mqttPkt(typ, flags byte, body ...[]byte) []byte {
	b := bytes.Join(body, nil)
	out := []byte{typ<<4 | flags}
	for n := len(b); ; {
		c := byte(n % 128)
		if n /= 128; n > 0 {
			c |= 0x80
		}
		out = append(out, c)
		if n == 0 {
			break
		}
	}
	return append(out, b...)
}

func mqttStr(s string) []byte { return append([]byte{byte(len(s) >> 8), byte(len(s))}, s...) }

func mqttConnect(clientID string, keepAlive int) []byte {
	return mqttPkt(mqtt.CONNECT, 0, mqttStr("MQTT"), []byte{4, 2, byte(keepAlive >> 8), byte(keepAlive)}, mqttStr(clientID))
}

// fakeBroker answers CONNECT, SUBSCRIBE and PINGREQ, echoes QoS 0
// PUBLISHes (retain flag and all) and never acknowledges QoS 1 ones.
func fakeBroker(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					h, body, err := mqtt.ReadPacket(r, mqtt.MaxRemaining)
					if err != nil {
						return
					}
					switch h.Type {
					case mqtt.CONNECT:
						_, _ = c.Write([]byte{0x20, 2, 0, 0})
					case mqtt.SUBSCRIBE: // grant the QoS asked for
						info, _ := mqtt.Check(h, body, 4)
						ack := append([]byte{}, body[:2]...)
						for _, f := range info.Filters {
							ack = append(ack, body[f.Opt]&3)
						}
						_, _ = c.Write(mqttPkt(mqtt.SUBACK, 0, ack))
					case mqtt.PINGREQ:
						_, _ = c.Write([]byte{0xd0, 0})
					case mqtt.PUBLISH:
						if h.Flags&6 == 0 {
							_, _ = c.Write(append(h.Raw, body...))
						}
					}
				}
			}()
		}
	}()
	return "tcp://" + ln.Addr().String()
}

// TestMQTTProxy (issue #406): packets pass both ways, and malformed packets,
// limits and refused CONNECTs close the connection with one log row each.
func TestMQTTProxy(t *testing.T) {
	backend := httptest.NewServer(http.NotFoundHandler())
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 100)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	svc := reg.List()[0]
	broker := fakeBroker(t)
	defer func(d time.Duration) { *proxy.MQTTConnectTimeout = d }(*proxy.MQTTConnectTimeout)
	*proxy.MQTTConnectTimeout = 300 * time.Millisecond

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := h.NewMQTTServer(ln, nil)
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	ok := storage.MQTT{Broker: broker, Default: true, MaxPacketKiB: 1}
	connack := []byte{0x20, 2, 0, 0}
	qos1 := func(id byte) []byte { return mqttPkt(mqtt.PUBLISH, 2, mqttStr("dev/t"), []byte{0, id}, []byte("x")) }
	pub := mqttPkt(mqtt.PUBLISH, 0, mqttStr("dev/t"), []byte("21.5"))
	for _, c := range []struct {
		name    string
		cfg     storage.MQTT
		first   []byte   // sent first, nil = nothing
		reply   []byte   // read back before the rest is sent
		then    [][]byte // sent after the reply
		want    []byte   // read back after that
		actions []string
	}{
		{"passes", ok, mqttConnect("dev-1", 60), connack, [][]byte{pub, {0xc0, 0}}, append(append([]byte{}, pub...), 0xd0, 0), []string{"mqtt_connect"}},
		{"no default", storage.MQTT{Broker: broker, MaxPacketKiB: 1}, mqttConnect("dev-1", 60), nil, nil, nil, []string{"mqtt_refused:no_service"}},
		{"connect timeout", ok, nil, nil, nil, nil, []string{"mqtt_refused:connect_timeout"}},
		{"not a connect", ok, pub, nil, nil, nil, []string{"mqtt_malformed:connect"}},
		{"bad filter", ok, mqttConnect("dev-1", 60), connack, [][]byte{mqttPkt(mqtt.SUBSCRIBE, 2, []byte{0, 1}, mqttStr("a/#/b"), []byte{0})}, nil, []string{"mqtt_connect", "mqtt_malformed:subscribe"}},
		{"too large", ok, mqttConnect("dev-1", 60), connack, [][]byte{mqttPkt(mqtt.PUBLISH, 0, mqttStr("t"), make([]byte, 2000))}, nil, []string{"mqtt_connect", "mqtt_violation:packet_size"}},
		{"keepalive", storage.MQTT{Broker: broker, Default: true, MaxPacketKiB: 1, KeepAliveMin: 10}, mqttConnect("dev-1", 0), []byte{0x20, 2, 0, 5}, nil, nil, []string{"mqtt_refused:keepalive"}},
		{"inflight", storage.MQTT{Broker: broker, Default: true, MaxPacketKiB: 1, MaxInflight: 2, MaxQoS: 2}, mqttConnect("dev-1", 60), connack, [][]byte{qos1(1), qos1(2), qos1(3)}, nil, []string{"mqtt_connect", "mqtt_violation:inflight"}},
		{"connect rate", storage.MQTT{Broker: broker, Default: true, MaxPacketKiB: 1, ConnectPerMin: 1}, mqttConnect("dev-1", 60), connack, nil, nil, []string{"mqtt_connect"}},
		{"connect rate again", storage.MQTT{Broker: broker, Default: true, MaxPacketKiB: 1, ConnectPerMin: 1}, mqttConnect("dev-1", 60), []byte{0x20, 2, 0, 3}, nil, nil, []string{"mqtt_refused:connect_rate"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := db.SetServiceMQTT(svc.ID, c.cfg); err != nil {
				t.Fatal(err)
			}
			if err := reg.Reload(db); err != nil {
				t.Fatal(err)
			}
			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			expect := func(want []byte) {
				t.Helper()
				got, err := io.ReadAll(io.LimitReader(conn, int64(len(want))))
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("read %x, %v; want %x", got, err, want)
				}
			}
			_, _ = conn.Write(c.first)
			expect(c.reply)
			for _, p := range c.then {
				_, _ = conn.Write(p)
			}
			expect(c.want)
			if c.name != "passes" && c.name != "connect rate" {
				// Closed by the proxy.
				if n, err := conn.Read(make([]byte, 1)); n != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("still open: %d %v", n, err)
				}
			}
			for i, want := range c.actions {
				select {
				case l := <-logs:
					blocked := want != "mqtt_connect"
					if l.Action != want || l.Blocked != blocked || l.Method != "CONNECT" || l.RequestID == "" || l.RealIP != "127.0.0.1" {
						t.Errorf("log %d = %+v, want %s", i, l, want)
					}
					if want == "mqtt_connect" && (l.Query != "client_id=dev-1" || l.Proto != "MQTT/3.1.1" || l.AppName != svc.Name) {
						t.Errorf("connect logged %+v", l)
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("%s not logged", want)
				}
			}
			conn.Close()
			select {
			case l := <-logs:
				t.Errorf("extra log %+v", l)
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

// TestMQTTOverTLS: MQTTS without SNI goes to the default service, and the
// log row carries the TLS version.
func TestMQTTOverTLS(t *testing.T) {
	backend := httptest.NewTLSServer(http.NotFoundHandler())
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 10)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	if err := db.SetServiceMQTT(reg.List()[0].ID, storage.MQTT{Broker: fakeBroker(t), Default: true, MaxPacketKiB: 1}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := h.NewMQTTServer(ln, backend.TLS.Clone())
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test cert
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(mqttConnect("dev-tls", 60))
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, []byte{0x20, 2, 0, 0}) {
		t.Fatalf("CONNACK %x, %v", got, err)
	}
	select {
	case l := <-logs:
		if l.Action != "mqtt_connect" || l.TLSVersion == "" {
			t.Errorf("logged %+v", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("not logged")
	}
}

// TestMQTTMosquitto runs a subscribe and a QoS 1 publish through the proxy
// to a real broker: PALISADE_TEST_MOSQUITTO=host:port (CI starts one).
func TestMQTTMosquitto(t *testing.T) {
	addr := os.Getenv("PALISADE_TEST_MOSQUITTO")
	if addr == "" {
		t.Skip("PALISADE_TEST_MOSQUITTO not set")
	}
	backend := httptest.NewServer(http.NotFoundHandler())
	defer backend.Close()
	h, db, reg := newTestHandlerDB(t, backend)
	if err := db.SetServiceMQTT(reg.List()[0].ID, storage.MQTT{Broker: "tcp://" + addr, Default: true, MaxPacketKiB: 256, MaxInflight: 1, MaxQoS: 2}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Reload(db); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := h.NewMQTTServer(ln, nil)
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	next := func(want byte) []byte {
		t.Helper()
		hdr, body, err := mqtt.ReadPacket(r, 1<<20)
		if err != nil || hdr.Type != want {
			t.Fatalf("got type %d, %v; want %d", hdr.Type, err, want)
		}
		return body
	}
	topic := "palisade/test/" + strings.ReplaceAll(t.Name(), "/", "-")
	_, _ = conn.Write(mqttConnect("palisade-test", 30))
	if body := next(mqtt.CONNACK); body[1] != 0 {
		t.Fatalf("CONNACK %x", body)
	}
	_, _ = conn.Write(mqttPkt(mqtt.SUBSCRIBE, 2, []byte{0, 1}, mqttStr(topic), []byte{1}))
	next(mqtt.SUBACK)
	// Two QoS 1 publishes one after the other: with MaxInflight 1 the
	// second passes only if the broker's PUBACK cleared the first.
	for id := byte(2); id <= 3; id++ {
		_, _ = conn.Write(mqttPkt(mqtt.PUBLISH, 2, mqttStr(topic), []byte{0, id}, []byte("hello")))
		for got := 0; got < 2; got++ { // the PUBACK and our own message, in either order
			hdr, body, err := mqtt.ReadPacket(r, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			if hdr.Type == mqtt.PUBLISH {
				pid := body[len(topic)+2 : len(topic)+4]
				_, _ = conn.Write(mqttPkt(mqtt.PUBACK, 0, pid))
			} else if hdr.Type != mqtt.PUBACK {
				t.Fatalf("got type %d", hdr.Type)
			}
		}
	}
	_, _ = conn.Write([]byte{0xe0, 0})
}

package mqtt

import (
	"bufio"
	"bytes"
	"errors"
	"testing"
)

// Pkt builds a packet: fixed header, remaining length, body.
func Pkt(typ, flags byte, body ...[]byte) []byte {
	b := bytes.Join(body, nil)
	out := []byte{typ<<4 | flags}
	n := len(b)
	for {
		c := byte(n % 128)
		n /= 128
		if n > 0 {
			c |= 0x80
		}
		out = append(out, c)
		if n == 0 {
			break
		}
	}
	return append(out, b...)
}

// S is a length-prefixed string.
func S(s string) []byte { return append([]byte{byte(len(s) >> 8), byte(len(s))}, s...) }

func connect(name string, level, flags byte, ka int, rest ...[]byte) []byte {
	return bytes.Join(append([][]byte{S(name), {level, flags, byte(ka >> 8), byte(ka)}}, rest...), nil)
}

func read(t *testing.T, raw []byte, max int) (Header, []byte, error) {
	t.Helper()
	return ReadPacket(bufio.NewReader(bytes.NewReader(raw)), max)
}

func TestReadHeader(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
		err  error
	}{
		{"pingreq", []byte{0xc0, 0}, nil},
		{"two byte length", Pkt(PUBLISH, 0, S("a"), make([]byte, 200)), nil},
		{"five byte length", []byte{0x30, 0xff, 0xff, 0xff, 0xff, 0x7f}, ErrMalformed},
		{"type 0", []byte{0x00, 0}, ErrMalformed},
		{"pubrel flags", []byte{PUBREL << 4, 2, 0, 1}, ErrMalformed},
		{"subscribe flags", []byte{SUBSCRIBE << 4, 0}, ErrMalformed},
		{"qos 3", []byte{0x36, 0}, ErrMalformed},
		{"over max", Pkt(PUBLISH, 0, S("a"), make([]byte, 2000)), ErrTooLarge},
		{"cut short", []byte{0x30, 10, 0}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := read(t, tc.raw, 1024)
			if tc.name == "cut short" {
				if err == nil {
					t.Fatal("a cut packet read")
				}
				return
			}
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
		})
	}
}

func TestParseConnect(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
		want Connect
		ok   bool
	}{
		{"3.1.1", connect("MQTT", 4, 0x02, 60, S("dev-1")), Connect{4, 60, "dev-1", ""}, true},
		{"3.1", connect("MQIsdp", 3, 0x02, 30, S("dev")), Connect{3, 30, "dev", ""}, true},
		{"user and password", connect("MQTT", 4, 0xc2, 0, S("c"), S("alice"), S("pw")), Connect{4, 0, "c", "alice"}, true},
		{"will", connect("MQTT", 4, 0x2e, 10, S("c"), S("dev/status"), S("gone")), Connect{4, 10, "c", ""}, true},
		{"5 with properties", connect("MQTT", 5, 0x02, 60, []byte{5, 0x11, 0, 0, 0, 30}, S("c")), Connect{5, 60, "c", ""}, true},
		{"5 will properties", connect("MQTT", 5, 0x06, 60, []byte{0}, S("c"), []byte{0}, S("t"), S("x")), Connect{5, 60, "c", ""}, true},
		{"5 password alone", connect("MQTT", 5, 0x42, 60, []byte{0}, S("c"), S("pw")), Connect{5, 60, "c", ""}, true},
		{"wrong name", connect("MQTX", 4, 2, 60, S("c")), Connect{}, false},
		{"name and level mismatch", connect("MQIsdp", 4, 2, 60, S("c")), Connect{}, false},
		{"level 6", connect("MQTT", 6, 2, 60, S("c")), Connect{}, false},
		{"reserved flag", connect("MQTT", 4, 3, 60, S("c")), Connect{}, false},
		{"will qos without will", connect("MQTT", 4, 0x0a, 60, S("c")), Connect{}, false},
		{"will qos 3", connect("MQTT", 4, 0x1e, 60, S("c"), S("t"), S("x")), Connect{}, false},
		{"will topic wildcard", connect("MQTT", 4, 0x06, 60, S("c"), S("a/#"), S("x")), Connect{}, false},
		{"3.1.1 password alone", connect("MQTT", 4, 0x42, 60, S("c"), S("pw")), Connect{}, false},
		{"trailing bytes", connect("MQTT", 4, 2, 60, S("c"), []byte{0}), Connect{}, false},
		{"missing client id", connect("MQTT", 4, 2, 60), Connect{}, false},
		{"nul in client id", connect("MQTT", 4, 2, 60, S("a\x00b")), Connect{}, false},
		{"bad utf-8", connect("MQTT", 4, 2, 60, S("\xff")), Connect{}, false},
		{"5 property length past the end", connect("MQTT", 5, 2, 60, []byte{50}, S("c")), Connect{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseConnect(tc.body)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v", err)
			}
			if tc.ok && got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	id := []byte{0, 7}
	for _, tc := range []struct {
		name    string
		raw     []byte
		version byte
		ok      bool
	}{
		{"publish qos 0", Pkt(PUBLISH, 0, S("dev/1/t"), []byte("21.5")), 4, true},
		{"publish qos 1", Pkt(PUBLISH, 2, S("dev/1/t"), id, []byte("x")), 4, true},
		{"publish 5 alias", Pkt(PUBLISH, 2, S(""), id, []byte{3, 0x23, 0, 1}), 5, true},
		{"publish empty topic 3.1.1", Pkt(PUBLISH, 0, S("")), 4, false},
		{"publish wildcard", Pkt(PUBLISH, 0, S("dev/+")), 4, false},
		{"publish id 0", Pkt(PUBLISH, 2, S("t"), []byte{0, 0}), 4, false},
		{"publish dup qos 0", Pkt(PUBLISH, 8, S("t")), 4, false},
		{"puback", Pkt(PUBACK, 0, id), 4, true},
		{"puback 3.1.1 extra", Pkt(PUBACK, 0, id, []byte{0}), 4, false},
		{"puback 5 reason", Pkt(PUBACK, 0, id, []byte{0x10}), 5, true},
		{"pubrel", Pkt(PUBREL, 2, id), 4, true},
		{"subscribe", Pkt(SUBSCRIBE, 2, id, S("dev/+/t"), []byte{1}, S("#"), []byte{0}), 4, true},
		{"subscribe 5 options", Pkt(SUBSCRIBE, 2, id, []byte{0}, S("a/#"), []byte{0x2d}), 5, true},
		{"subscribe no filters", Pkt(SUBSCRIBE, 2, id), 4, false},
		{"subscribe bad #", Pkt(SUBSCRIBE, 2, id, S("a/#/b"), []byte{0}), 4, false},
		{"subscribe bad +", Pkt(SUBSCRIBE, 2, id, S("a+"), []byte{0}), 4, false},
		{"subscribe qos 3", Pkt(SUBSCRIBE, 2, id, S("a"), []byte{3}), 4, false},
		{"subscribe 3.1.1 option bits", Pkt(SUBSCRIBE, 2, id, S("a"), []byte{4}), 4, false},
		{"subscribe missing options", Pkt(SUBSCRIBE, 2, id, S("a")), 4, false},
		{"unsubscribe", Pkt(UNSUBSCRIBE, 2, id, S("a/#")), 4, true},
		{"pingreq", Pkt(PINGREQ, 0), 4, true},
		{"disconnect 5 reason", Pkt(DISCONNECT, 0, []byte{0x04, 0}), 5, true},
		{"disconnect 3.1.1 body", Pkt(DISCONNECT, 0, []byte{0}), 4, false},
		{"auth 5", Pkt(AUTH, 0, []byte{0x18, 0}), 5, true},
		{"auth 3.1.1", Pkt(AUTH, 0), 4, false},
		{"second connect", Pkt(CONNECT, 0, connect("MQTT", 4, 2, 60, S("c"))), 4, false},
		{"connack from client", Pkt(CONNACK, 0, []byte{0, 0}), 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, body, err := read(t, tc.raw, 1<<20)
			if err == nil {
				_, err = Check(h, body, tc.version)
			}
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestRefusal(t *testing.T) {
	if got := Refusal(4, V3NotAuthorized, V5NotAuthorized); !bytes.Equal(got, []byte{0x20, 2, 0, 5}) {
		t.Errorf("3.1.1 = %x", got)
	}
	if got := Refusal(5, V3Unavailable, V5ConnRate); !bytes.Equal(got, []byte{0x20, 3, 0, 0x9f, 0}) {
		t.Errorf("5 = %x", got)
	}
}

// FuzzMQTTPacket feeds arbitrary bytes through everything a client's
// packets go through; none of it may panic.
func FuzzMQTTPacket(f *testing.F) {
	f.Add(Pkt(CONNECT, 0, connect("MQTT", 4, 0xc2, 60, S("c"), S("u"), S("p"))), byte(4))
	f.Add(Pkt(CONNECT, 0, connect("MQTT", 5, 0x06, 60, []byte{0}, S("c"), []byte{0}, S("t"), S("x"))), byte(5))
	f.Add(Pkt(PUBLISH, 2, S("a/b"), []byte{0, 1}, []byte("x")), byte(5))
	f.Add(Pkt(SUBSCRIBE, 2, []byte{0, 1}, S("a/+/#"), []byte{1}), byte(4))
	f.Add([]byte{0x30, 0xff, 0xff, 0xff, 0x7f}, byte(4))
	f.Fuzz(func(t *testing.T, raw []byte, version byte) {
		r := bufio.NewReader(bytes.NewReader(raw))
		for {
			h, body, err := ReadPacket(r, 1<<16)
			if err != nil {
				return
			}
			if h.Type == CONNECT {
				_, _ = ParseConnect(body)
			} else {
				_, _ = Check(h, body, version)
			}
		}
	})
}

package mqtt

import (
	"bufio"
	"bytes"
	"testing"
)

func TestParseACL(t *testing.T) {
	rules, err := ParseACL("# devices\nallow pub devices/%c/telemetry/#\n\ndeny sub devices/+/secret\nallow all fleet/%u/+\n")
	if err != nil || len(rules) != 3 || !rules[0].Pub || rules[0].Sub || rules[1].Allow || !rules[2].Pub || !rules[2].Sub {
		t.Fatalf("rules %+v, %v", rules, err)
	}
	for _, bad := range []string{"allow pub", "permit pub a", "allow read a", "allow pub a/#/b", "allow pub a+", "allow pub a b"} {
		if _, err := ParseACL(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestACL(t *testing.T) {
	rules, _ := ParseACL(`deny sub devices/+/secret/#
allow pub devices/%c/telemetry/#
allow sub devices/%c/cmd/#
allow sub fleet/+/status
allow sub $SYS/broker/uptime
allow pub users/%u/out`)
	dev := Client{ID: "dev-1", User: "alice"}
	for _, tc := range []struct {
		name  string
		c     Client
		pub   bool // else sub
		topic string
		ok    bool
	}{
		{"own telemetry", dev, true, "devices/dev-1/telemetry/temp", true},
		{"other device", dev, true, "devices/dev-2/telemetry/temp", false},
		{"no rule", dev, true, "fleet/x/status", false},
		{"username", dev, true, "users/alice/out", true},
		{"no username", Client{ID: "dev-1"}, true, "users//out", false},
		{"wildcard client id", Client{ID: "+"}, true, "devices/x/telemetry/t", false},
		{"slash client id", Client{ID: "a/b"}, true, "devices/a/b/telemetry/t", false},
		{"own commands", dev, false, "devices/dev-1/cmd/#", true},
		{"narrower", dev, false, "devices/dev-1/cmd/reboot", true},
		{"other commands", dev, false, "devices/+/cmd/#", false},
		{"everything", dev, false, "#", false},
		{"fleet status", dev, false, "fleet/+/status", true},
		{"fleet wider", dev, false, "fleet/#", false},
		{"sys named", dev, false, "$SYS/broker/uptime", true},
		{"sys all", dev, false, "$SYS/#", false},
		{"deny overlaps", Client{ID: "secret"}, false, "devices/+/secret/x", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := AllowSubscribe(rules, tc.c, tc.topic)
			if tc.pub {
				got = AllowPublish(rules, tc.c, tc.topic)
			}
			if got != tc.ok {
				t.Fatalf("got %v", got)
			}
		})
	}
	all, _ := ParseACL("allow sub #")
	if !AllowSubscribe(all, dev, "#") || AllowSubscribe(all, dev, "$SYS/#") {
		t.Error(`"allow sub #" must name "#" but not "$SYS/#"`)
	}
}

func TestCoversAndOverlap(t *testing.T) {
	for _, tc := range []struct {
		a, b          string
		covers, overl bool
	}{
		{"a/#", "a", true, true},
		{"a/#", "a/b/c", true, true},
		{"a/+", "a/b", true, true},
		{"a/+", "a/b/c", false, false},
		{"a/+", "a/#", false, true},
		{"a/b", "a/+", false, true},
		{"#", "$SYS/x", false, false},
		{"+/x", "$SYS/x", false, false},
		{"$SYS/#", "$SYS/x", true, true},
		{"a/b", "c/d", false, false},
	} {
		if got := Covers(tc.a, tc.b); got != tc.covers {
			t.Errorf("Covers(%q, %q) = %v", tc.a, tc.b, got)
		}
		if got := overlap(tc.a, tc.b); got != tc.overl {
			t.Errorf("overlap(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

func TestGlobAndUnshare(t *testing.T) {
	for _, tc := range []struct {
		p, s string
		ok   bool
	}{
		{"sensor-*", "sensor-12", true},
		{"sensor-*", "pump-1", false},
		{"*-eu-*", "s-eu-1", true},
		{"a*a", "a", false},
		{"exact", "exact", true},
		{"*", "", true},
	} {
		if Glob(tc.p, tc.s) != tc.ok {
			t.Errorf("Glob(%q, %q) = %v", tc.p, tc.s, !tc.ok)
		}
	}
	if Unshare("$share/g/a/#") != "a/#" || Unshare("a/b") != "a/b" {
		t.Error("Unshare")
	}
}

func TestCheckInfo(t *testing.T) {
	raw := Pkt(SUBSCRIBE, 2, []byte{0, 9}, S("a/+"), []byte{2}, S("b"), []byte{1})
	h, body, _ := ReadPacket(bufio.NewReader(bytes.NewReader(raw)), 1024)
	info, err := Check(h, body, 4)
	if err != nil || info.PacketID != 9 || len(info.Filters) != 2 || body[info.Filters[0].Opt] != 2 || body[info.Filters[1].Opt] != 1 {
		t.Fatalf("info %+v, %v", info, err)
	}
	raw = Pkt(PUBLISH, 3, S(""), []byte{0, 4}, []byte{3, 0x23, 0, 7}, []byte("x"))
	h, body, _ = ReadPacket(bufio.NewReader(bytes.NewReader(raw)), 1024)
	if info, err := Check(h, body, 5); err != nil || info.Alias != 7 || !info.Retain || info.QoS != 1 {
		t.Fatalf("alias publish %+v, %v", info, err)
	}
	raw = Pkt(PUBLISH, 0, S(""), []byte{2, 0x01, 1}) // empty topic, no alias
	h, body, _ = ReadPacket(bufio.NewReader(bytes.NewReader(raw)), 1024)
	if _, err := Check(h, body, 5); err == nil {
		t.Fatal("empty topic without an alias passed")
	}
}

func FuzzACL(f *testing.F) {
	f.Add("allow pub devices/%c/#\ndeny sub $SYS/#", "devices/c/x")
	f.Add("allow all #", "#")
	f.Fuzz(func(t *testing.T, acl, topic string) {
		rules, err := ParseACL(acl)
		if err != nil {
			return
		}
		c := Client{ID: "c", User: "u"}
		_ = AllowPublish(rules, c, topic)
		if ValidFilter(topic) {
			_ = AllowSubscribe(rules, c, topic)
		}
	})
}

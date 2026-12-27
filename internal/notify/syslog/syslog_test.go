package syslog

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"palisade/internal/notify/metrics"
	"palisade/internal/storage"
)

func TestNew(t *testing.T) {
	cases := []struct {
		target, network, addr, host string
		ok                          bool
	}{
		{"udp://siem.example", "udp", "siem.example:514", "", true},
		{"tcp://10.0.0.5:1514", "tcp", "10.0.0.5:1514", "", true},
		{"tcp+tls://siem.example", "tcp", "siem.example:6514", "siem.example", true},
		{"tcp+tls://[2001:db8::1]:7000", "tcp", "[2001:db8::1]:7000", "2001:db8::1", true},
		{"http://siem.example", "", "", "", false},
		{"siem.example:514", "", "", "", false},
		{"udp://", "", "", "", false},
		{"udp://siem.example/x", "", "", "", false},
		{"tcp://u:p@siem.example", "", "", "", false},
	}
	for _, c := range cases {
		s, err := New(c.target, false, false)
		if (err == nil) != c.ok {
			t.Errorf("New(%q) err = %v, want ok %v", c.target, err, c.ok)
			continue
		}
		if err != nil {
			continue
		}
		s.Close()
		if s.network != c.network || s.addr != c.addr || s.host != c.host {
			t.Errorf("New(%q) = %s %s %q, want %s %s %q", c.target, s.network, s.addr, s.host, c.network, c.addr, c.host)
		}
	}
}

var header = regexp.MustCompile(`^<(\d+)>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z \S+ palisade \d+ (\S+) - (\{.*\})$`)

func TestFormat(t *testing.T) {
	ts := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	base := storage.RequestLog{
		Timestamp: ts, RealIP: "203.0.113.7", Method: "POST", Host: "app.example", Path: "/login",
		Status: 403, HeadersJSON: `{"Cookie":"sid=secret"}`, MatchedRules: `[{"id":942100}]`,
	}
	blocked, challenged, allowed := base, base, base
	blocked.Blocked, blocked.RuleID, blocked.Action = true, 942100, "waf_rule"
	challenged.Action, challenged.Status = "bot_challenge", 307
	allowed.Status = 200
	cases := []struct {
		name  string
		e     storage.RequestLog
		ocsf  bool
		pri   int
		msgID string
		check func(map[string]any) bool
	}{
		{"blocked json", blocked, false, 16*8 + 4, "blocked", func(m map[string]any) bool { return m["RuleID"] == 942100.0 && m["Blocked"] == true }},
		{"challenged json", challenged, false, 16*8 + 5, "event", func(m map[string]any) bool { return m["Action"] == "bot_challenge" }},
		{"allowed json", allowed, false, 16*8 + 6, "request", func(m map[string]any) bool { return m["Status"] == 200.0 }},
		{"blocked ocsf", blocked, true, 16*8 + 4, "blocked", func(m map[string]any) bool {
			return m["class_uid"] == 4002.0 && m["activity_id"] == 6.0 && m["type_uid"] == 400206.0 &&
				m["disposition_id"] == 2.0 && m["action_id"] == 2.0 && m["time"] == float64(ts.UnixMilli()) &&
				m["firewall_rule"].(map[string]any)["uid"] == "942100"
		}},
		{"allowed ocsf", allowed, true, 16*8 + 6, "request", func(m map[string]any) bool {
			return m["disposition_id"] == 1.0 && m["severity_id"] == 1.0 && m["firewall_rule"] == nil
		}},
	}
	for _, c := range cases {
		s := &Sender{ocsf: c.ocsf, hostname: "waf1", pid: "42"}
		msg, err := s.Format(c.e)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if strings.Contains(string(msg), "secret") || strings.Contains(string(msg), "942100}]") {
			t.Errorf("%s: headers or matched rules leaked: %s", c.name, msg)
		}
		m := header.FindStringSubmatch(string(msg))
		if m == nil {
			t.Fatalf("%s: not RFC 5424: %s", c.name, msg)
		}
		if pri, _ := strconv.Atoi(m[1]); pri != c.pri || m[2] != c.msgID {
			t.Errorf("%s: pri %s msgid %s, want %d %s", c.name, m[1], m[2], c.pri, c.msgID)
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(m[3]), &body); err != nil || !c.check(body) {
			t.Errorf("%s: body %s (%v)", c.name, m[3], err)
		}
	}
}

// A newline in a client field must not start a second syslog line.
func TestFormatOneLine(t *testing.T) {
	s := &Sender{hostname: "-", pid: "1"}
	msg, _ := s.Format(storage.RequestLog{Blocked: true, UserAgent: "x\n<134>1 forged", Path: "/\r\n"})
	if strings.ContainsAny(string(msg), "\r\n") {
		t.Errorf("raw newline in %q", msg)
	}
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// readFrame reads one RFC 6587 octet-counted message.
func readFrame(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	n, err := r.ReadString(' ')
	if err != nil {
		t.Fatal(err)
	}
	size, err := strconv.Atoi(strings.TrimSpace(n))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

// TestDeliver: only security events go out unless all is set, over UDP
// (one datagram each) and TCP+TLS (octet counted), and Close flushes.
func TestDeliver(t *testing.T) {
	events := []storage.RequestLog{
		{Path: "/clean", Status: 200},
		{Path: "/blocked", Blocked: true, Action: "waf_rule"},
		{Path: "/flagged", Action: "schema_violation:log"},
	}

	t.Run("udp", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		s, err := New("udp://"+pc.LocalAddr().String(), false, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			s.Push(e)
		}
		s.Close()
		var got []string
		buf := make([]byte, 64<<10)
		for range 2 {
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, string(buf[:n]))
		}
		if !strings.Contains(got[0], `"/blocked"`) || !strings.Contains(got[1], `"/flagged"`) {
			t.Errorf("got %q", got)
		}
	})

	t.Run("tls all", func(t *testing.T) {
		cert, pool := selfSigned(t)
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		s, err := New("tcp+tls://"+ln.Addr().String(), true, true)
		if err != nil {
			t.Fatal(err)
		}
		s.roots = pool // before the first Push, so before the first dial
		for _, e := range events {
			s.Push(e)
		}
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		r := bufio.NewReader(conn)
		for _, want := range []string{"/clean", "/blocked", "/flagged"} {
			if msg := readFrame(t, r); !strings.Contains(msg, `"path":"`+want+`"`) || !strings.Contains(msg, `"class_uid":4002`) {
				t.Errorf("want %s, got %s", want, msg)
			}
		}
		s.Close()
	})
}

// An unreachable collector drops and counts, without blocking Push or
// redialing per message.
func TestDropped(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens: dial refused
	before := dropped(t)
	s, err := New("tcp://"+addr, false, false)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for range queueSize + 50 {
		s.Push(storage.RequestLog{Blocked: true})
	}
	if time.Since(start) > time.Second {
		t.Error("Push blocked")
	}
	s.Close()
	if got := dropped(t) - before; got != queueSize+50 {
		t.Errorf("dropped %v, want %d", got, queueSize+50)
	}
}

func dropped(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.SyslogDropped.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

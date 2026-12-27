package proxy_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"palisade/internal/storage"

	"github.com/labstack/echo/v5"
)

// clientFrame is a masked, final client frame.
func clientFrame(op byte, payload []byte) []byte {
	f := []byte{0x80 | op}
	if n := len(payload); n < 126 {
		f = append(f, 0x80|byte(n))
	} else {
		f = append(f, 0x80|126, byte(n>>8), byte(n))
	}
	f = append(f, 9, 8, 7, 6)
	for i, c := range payload {
		f = append(f, c^[]byte{9, 8, 7, 6}[i&3])
	}
	return f
}

// TestWebSocketInspection (issue #403): after the upgrade, client messages
// over the size limit or refused by CRS close the connection (enforce) or
// are only logged (log), with the request id of the upgrade; extensions
// never reach the backend.
func TestWebSocketInspection(t *testing.T) {
	extensions := make(chan string, 10)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extensions <- r.Header.Get("Sec-WebSocket-Extensions")
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw) // echo the client's frames back
	}))
	defer backend.Close()

	h, db, reg := newTestHandlerDB(t, backend)
	logs := make(chan storage.RequestLog, 100)
	db.SetWebhookFn(func(l storage.RequestLog) { logs <- l })
	svc := reg.List()[0]
	if err := db.SetServiceBotMode(svc.ID, "off"); err != nil {
		t.Fatal(err)
	}
	e := echo.New()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = h.Handle(e.NewContext(r, w))
	}))
	defer front.Close()

	small := clientFrame(1, []byte(`{"text":"hello"}`))
	big := clientFrame(2, bytes.Repeat([]byte("b"), 2000))
	sqli := clientFrame(1, []byte(`{"q":"1' UNION SELECT username, password FROM users--"}`))

	cases := []struct {
		name   string
		cfg    storage.WebSocket
		send   []byte
		echo   []byte // bytes the backend sends back (enforce closes both sides at once, so none is certain)
		code   int    // close code the client gets, 0 = none
		action string
		rule   bool
	}{
		{"enforce size", storage.WebSocket{Mode: "enforce", MaxMessageKiB: 1}, append(append([]byte{}, small...), big...), nil, 1009, "ws_violation:size", false},
		{"enforce crs", storage.WebSocket{Mode: "enforce", CRS: true}, append(append([]byte{}, small...), sqli...), nil, 1008, "ws_violation:waf", true},
		{"log size", storage.WebSocket{Mode: "log", MaxMessageKiB: 1}, append(append([]byte{}, big...), small...), append(append([]byte{}, big...), small...), 0, "ws_violation:size:log", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := db.SetServiceWebSocket(svc.ID, c.cfg); err != nil {
				t.Fatal(err)
			}
			if err := reg.Reload(db); err != nil {
				t.Fatal(err)
			}
			conn, err := net.Dial("tcp", front.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: app.example\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n"+
				"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
				"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("handshake: %v %v", resp, err)
			}
			if ext := <-extensions; ext != "" {
				t.Errorf("backend got Sec-WebSocket-Extensions %q", ext)
			}
			if _, err := conn.Write(c.send); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(c.echo))
			if _, err := io.ReadFull(br, got); err != nil || !bytes.Equal(got, c.echo) {
				t.Fatalf("echo: %v", err)
			}
			if c.code != 0 {
				// The close frame comes first: it is written at the violation.
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x88 || int(binary.BigEndian.Uint16(hdr[2:])) != c.code {
					t.Fatalf("close frame %x, %v; want code %d", hdr, err, c.code)
				}
			}
			select {
			case l := <-logs:
				if l.Action != c.action || l.Blocked != (c.cfg.Mode == "enforce") || (l.RuleID != 0) != c.rule || l.RequestID == "" || l.Path != "/ws" {
					t.Errorf("logged %+v", l)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("violation not logged")
			}
			conn.Close()
			select { // the upgrade request itself, once the connection ends
			case l := <-logs:
				if !strings.HasPrefix(l.Path, "/ws") {
					t.Errorf("then logged %+v", l)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("upgrade request not logged")
			}
		})
	}
}

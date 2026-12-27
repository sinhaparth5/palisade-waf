package wsinspect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// frame builds a client frame (masked unless unmasked is set).
func frame(fin bool, op byte, payload []byte, unmasked ...bool) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	f := []byte{b0}
	maskBit := byte(0x80)
	if len(unmasked) > 0 {
		maskBit = 0
	}
	switch n := len(payload); {
	case n < 126:
		f = append(f, maskBit|byte(n))
	case n < 1<<16:
		f = append(f, maskBit|126, byte(n>>8), byte(n))
	default:
		f = append(f, maskBit|127)
		f = binary.BigEndian.AppendUint64(f, uint64(n))
	}
	if maskBit == 0 {
		return append(f, payload...)
	}
	key := [4]byte{1, 2, 3, 4}
	f = append(f, key[:]...)
	for i, c := range payload {
		f = append(f, c^key[i&3])
	}
	return f
}

func cat(fs ...[]byte) []byte { return bytes.Join(fs, nil) }

func refuse(bad string) func([]byte) string {
	return func(t []byte) string {
		if bytes.Contains(t, []byte(bad)) {
			return "waf"
		}
		return ""
	}
}

func TestFeed(t *testing.T) {
	big := bytes.Repeat([]byte("a"), 70000)
	text := frame(true, 1, []byte("hello"))
	ping := frame(true, 9, []byte("p"))
	cases := []struct {
		name string
		lim  Limits
		in   []byte
		want int    // bytes of in forwarded before the violation (len(in) = all)
		code int    // 0 = none
		why  string // violation reason
	}{
		{"text and binary pass", Limits{MaxMessage: 100}, cat(text, frame(true, 2, []byte{0, 1}), ping), -1, 0, ""},
		{"64-bit length passes", Limits{}, frame(true, 2, big), -1, 0, ""},
		{"fragmented over size", Limits{MaxMessage: 8}, cat(text, frame(false, 1, []byte("abcde")), ping, frame(true, 0, []byte("fghij"))), len(text) + 11 + len(ping), CodeTooBig, "size"},
		{"one frame over size", Limits{MaxMessage: 4}, text, 0, CodeTooBig, "size"},
		{"rate", Limits{PerSecond: 2}, cat(text, ping, text, text), 2*len(text) + len(ping), CodePolicy, "rate"},
		{"unmasked", Limits{}, frame(true, 1, []byte("x"), true), 0, CodeProtocol, "protocol"},
		{"rsv bit", Limits{}, append([]byte{0xc1}, frame(true, 1, []byte("x"))[1:]...), 0, CodeProtocol, "protocol"},
		{"continuation first", Limits{}, frame(true, 0, []byte("x")), 0, CodeProtocol, "protocol"},
		{"text inside text", Limits{}, cat(frame(false, 1, []byte("a")), text), 7, CodeProtocol, "protocol"},
		{"bad opcode", Limits{}, frame(true, 3, nil), 0, CodeProtocol, "protocol"},
		{"fragmented ping", Limits{}, frame(false, 9, nil), 0, CodeProtocol, "protocol"},
		{"long ping", Limits{}, frame(true, 9, bytes.Repeat([]byte("p"), 126)), 0, CodeProtocol, "protocol"},
		{"check passes", Limits{Check: refuse("evil")}, cat(frame(false, 1, []byte("he")), ping, frame(true, 0, []byte("llo"))), -1, 0, ""},
		{"check refuses fragmented", Limits{Check: refuse("evil")}, cat(text, frame(false, 1, []byte("ev")), ping, frame(true, 0, []byte("il"))), len(text), CodePolicy, "waf"},
		{"check skips binary", Limits{Check: refuse("evil")}, frame(true, 2, []byte("evil")), -1, 0, ""},
		{"held message bounded", Limits{Check: refuse("evil")}, frame(true, 1, bytes.Repeat([]byte("a"), holdMax+1)), 0, CodeTooBig, "size"},
	}
	for _, c := range cases {
		for _, step := range []int{1, 7, len(c.in)} {
			in := New(c.lim)
			in.now = func() time.Time { return time.Unix(100, 0) }
			var out []byte
			var v *Violation
			for i := 0; i < len(c.in) && v == nil; i += step {
				var o []byte
				o, v = in.Feed(c.in[i:min(i+step, len(c.in))])
				out = append(out, o...)
				if v != nil {
					// Everything else is in Rest, in order, except bytes not yet fed.
					fed := min(i+step, len(c.in))
					if got := cat(out, in.rest); !bytes.Equal(got, c.in[:fed]) {
						t.Errorf("%s/%d: out+rest is not the input", c.name, step)
					}
				}
			}
			want := c.want
			if want < 0 {
				want = len(c.in)
			}
			if !bytes.Equal(out, c.in[:want]) {
				t.Errorf("%s/%d: forwarded %d bytes, want %d", c.name, step, len(out), want)
			}
			switch {
			case c.code == 0 && v != nil:
				t.Errorf("%s/%d: violation %+v", c.name, step, *v)
			case c.code != 0 && (v == nil || v.Code != c.code || v.Reason != c.why):
				t.Errorf("%s/%d: violation %+v, want %d %s", c.name, step, v, c.code, c.why)
			}
		}
	}
}

func TestRateWindow(t *testing.T) {
	clock := time.Unix(100, 0)
	in := New(Limits{PerSecond: 1})
	in.now = func() time.Time { return clock }
	text := frame(true, 1, []byte("x"))
	for i := range 3 {
		if _, v := in.Feed(text); v != nil {
			t.Fatalf("message %d refused one second apart", i)
		}
		clock = clock.Add(time.Second)
	}
	if _, v := in.Feed(cat(text, text)); v == nil || v.Reason != "rate" {
		t.Errorf("two in one second: %+v", v)
	}
}

// readClose reads the server close frame the client gets.
func readClose(t *testing.T, c net.Conn) (int, string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil {
		t.Fatal(err)
	}
	if h[0] != 0x88 {
		t.Fatalf("not a close frame: %x", h)
	}
	body := make([]byte, h[1])
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	return int(binary.BigEndian.Uint16(body)), string(body[2:])
}

func TestConn(t *testing.T) {
	text := frame(true, 1, []byte("hello"))
	big := frame(true, 1, []byte("too long"))

	t.Run("enforce", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		var got []Violation
		c := Wrap(server, Limits{MaxMessage: 5}, true, func(v Violation) { got = append(got, v) })
		code, reason := 0, ""
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = client.Write(cat(text, big))
			code, reason = readClose(t, client)
		}()
		data, err := io.ReadAll(c)
		if !errors.Is(err, ErrViolation) || !bytes.Equal(data, text) {
			t.Fatalf("read %q, %v", data, err)
		}
		<-done
		if code != CodeTooBig || reason != "size" || len(got) != 1 {
			t.Errorf("close %d %q, reports %v", code, reason, got)
		}
		if _, err := c.Write(text); err == nil {
			t.Error("write after the close frame")
		}
	})

	t.Run("no close frame mid server frame", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		c := Wrap(server, Limits{MaxMessage: 5}, true, func(Violation) {})
		half := []byte{0x81, 10, 'a', 'b'} // server text frame of 10, 2 written
		go func() { _, _ = io.ReadAll(client) }()
		if _, err := c.Write(half); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = client.Write(big) }()
		if _, err := io.ReadAll(c); !errors.Is(err, ErrViolation) {
			t.Fatal(err)
		}
		if c.server.atBoundary() {
			t.Error("boundary tracking lost the open frame")
		}
	})

	t.Run("log", func(t *testing.T) {
		client, server := net.Pipe()
		var got []Violation
		c := Wrap(server, Limits{MaxMessage: 5}, false, func(v Violation) { got = append(got, v) })
		in := cat(text, big, big, text)
		go func() { _, _ = client.Write(in); client.Close() }()
		data, err := io.ReadAll(c)
		if err != nil || !bytes.Equal(data, in) {
			t.Fatalf("read %d of %d bytes, %v", len(data), len(in), err)
		}
		if len(got) != 1 || got[0].Reason != "size" {
			t.Errorf("reports %v", got)
		}
	})
}

func TestFrameEnds(t *testing.T) {
	var f frameEnds
	stream := cat([]byte{0x81, 3, 'a', 'b', 'c'}, []byte{0x82, 126, 0, 200}, bytes.Repeat([]byte{0}, 200), []byte{0x89, 0})
	for i := range stream {
		f.feed(stream[i : i+1])
		end := i == 4 || i == 4+4+200 || i == len(stream)-1
		if f.atBoundary() != end {
			t.Fatalf("byte %d: boundary %v", i, f.atBoundary())
		}
	}
}

func TestAction(t *testing.T) {
	if a := Action(Violation{CodeTooBig, "size"}, true); a != "ws_violation:size" {
		t.Error(a)
	}
	if a := Action(Violation{CodePolicy, "rate"}, false); a != "ws_violation:rate:log" {
		t.Error(a)
	}
}

// FuzzWSFrame: whatever the bytes and however they are split, the parser
// never panics and loses or reorders nothing: what it forwarded plus what
// it still holds (or Rest after a violation) is the input.
func FuzzWSFrame(f *testing.F) {
	f.Add(cat(frame(true, 1, []byte("hello")), frame(false, 2, []byte("ab")), frame(true, 9, nil), frame(true, 0, []byte("c"))), uint8(3), uint16(16))
	f.Add(frame(true, 2, bytes.Repeat([]byte("z"), 300)), uint8(1), uint16(0))
	f.Add([]byte{0x81, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0}, uint8(2), uint16(0))
	f.Fuzz(func(t *testing.T, data []byte, step uint8, max uint16) {
		in := New(Limits{MaxMessage: int(max), PerSecond: 50, Check: refuse("evil")})
		s := int(step%64) + 1
		var out []byte
		for i := 0; i < len(data); i += s {
			o, v := in.Feed(data[i:min(i+s, len(data))])
			out = append(out, o...)
			if v != nil {
				if !bytes.Equal(cat(out, in.rest), data[:min(i+s, len(data))]) {
					t.Fatal("out+rest is not the input")
				}
				return
			}
		}
		if !bytes.Equal(cat(out, in.hold, in.hdr), data) {
			t.Fatal("out+held is not the input")
		}
	})
}

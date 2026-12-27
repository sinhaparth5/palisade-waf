// Package wsinspect checks the frames a WebSocket client sends after the
// upgrade (issue #403): message size, messages per second, protocol errors
// and, optionally, each text message through a check such as the WAF. It
// reads along with the proxy's copy from client to backend, so nothing is
// buffered except a text message being held for the check.
//
// Extensions are not supported: the proxy strips Sec-WebSocket-Extensions
// from the handshake, so no permessage-deflate is negotiated and a frame
// with an RSV bit set is a protocol error.
package wsinspect

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

// Close codes (RFC 6455 section 7.4.1).
const (
	CodeProtocol = 1002
	CodePolicy   = 1008
	CodeTooBig   = 1009
)

// holdMax bounds a text message held for Check when MaxMessage is 0.
const holdMax = 1 << 20

// Limits configures an Inspector. Zero values are off.
type Limits struct {
	MaxMessage int // bytes of one message, across its frames
	PerSecond  int // data messages started per second
	// Check sees each complete text message and returns a reason to
	// refuse it, or "".
	Check func(text []byte) string
}

// Violation is why a connection was refused.
type Violation struct {
	Code   int
	Reason string // "size", "rate", "protocol" or Check's reason
}

// Inspector parses client frames (masked, RFC 6455 section 5.2).
type Inspector struct {
	lim Limits
	now func() time.Time

	hdr     []byte // bytes of the frame header read so far
	remain  uint64 // payload bytes left in the current frame
	mask    [4]byte
	maskPos int
	opcode  byte // of the current frame
	fin     bool

	inMsg   bool   // a data message has started and not finished
	text    bool   // the current message is text
	msgLen  uint64 // payload bytes of the current message so far
	holding bool   // the current text message is held for Check
	hold    []byte // raw bytes held, sent once Check passes
	msg     []byte // unmasked text of the held message

	window time.Time
	count  int

	rest []byte // after a violation: the bytes Feed did not return
}

// New returns an Inspector for lim.
func New(lim Limits) *Inspector { return &Inspector{lim: lim, now: time.Now} }

// Feed parses b and returns the bytes that may go on to the backend. On a
// violation it returns the bytes before the frame (or held message) that
// caused it, and Rest has the others in order; Feed must not be called again.
func (in *Inspector) Feed(b []byte) ([]byte, *Violation) {
	out := make([]byte, 0, len(b))
	fail := func(v *Violation) ([]byte, *Violation) {
		in.rest = append(append(append([]byte{}, in.hold...), in.hdr...), b...)
		return out, v
	}
	emit := func(p []byte) {
		if in.holding {
			in.hold = append(in.hold, p...)
		} else {
			out = append(out, p...)
		}
	}
	for len(b) > 0 {
		if in.remain == 0 {
			in.hdr = append(in.hdr, b[0])
			b = b[1:]
			if !in.headerDone() {
				continue
			}
			if v := in.startFrame(); v != nil {
				return fail(v)
			}
			emit(in.hdr)
			in.hdr = in.hdr[:0]
			if in.remain == 0 {
				if v := in.endFrame(); v != nil {
					return fail(v)
				}
				out = in.release(out)
			}
			continue
		}
		n := min(uint64(len(b)), in.remain)
		chunk := b[:n]
		if in.holding && in.opcode <= 2 {
			for _, c := range chunk {
				in.msg = append(in.msg, c^in.mask[in.maskPos&3])
				in.maskPos++
			}
		}
		emit(chunk)
		b = b[n:]
		in.remain -= n
		if in.remain == 0 {
			if v := in.endFrame(); v != nil {
				return fail(v)
			}
			out = in.release(out)
		}
	}
	return out, nil
}

// headerDone reports whether hdr holds a whole frame header.
func (in *Inspector) headerDone() bool {
	if len(in.hdr) < 2 {
		return false
	}
	if in.hdr[1]&0x80 == 0 {
		return true // unmasked: startFrame refuses it now
	}
	need := 2 + 4
	switch in.hdr[1] & 0x7f {
	case 126:
		need += 2
	case 127:
		need += 8
	}
	return len(in.hdr) >= need
}

var errProtocol = &Violation{CodeProtocol, "protocol"}

// startFrame checks a complete header in hdr.
func (in *Inspector) startFrame() *Violation {
	h := in.hdr
	in.fin, in.opcode = h[0]&0x80 != 0, h[0]&0x0f
	if h[0]&0x70 != 0 || h[1]&0x80 == 0 { // RSV bits, or an unmasked client frame
		return errProtocol
	}
	n := uint64(h[1] & 0x7f)
	off := 2
	switch n {
	case 126:
		n, off = uint64(binary.BigEndian.Uint16(h[2:])), 4
	case 127:
		n, off = binary.BigEndian.Uint64(h[2:]), 10
		if n>>63 != 0 {
			return errProtocol
		}
	}
	copy(in.mask[:], h[off:])
	in.remain = n
	switch in.opcode {
	case 8, 9, 10: // close, ping, pong
		if !in.fin || n > 125 {
			return errProtocol
		}
		return nil
	case 0: // continuation
		if !in.inMsg {
			return errProtocol
		}
	case 1, 2:
		if in.inMsg {
			return errProtocol
		}
		if v := in.rate(); v != nil {
			return v
		}
		in.inMsg, in.text, in.msgLen = true, in.opcode == 1, 0
		if in.text && in.lim.Check != nil {
			in.holding, in.maskPos = true, 0
		}
	default:
		return errProtocol
	}
	in.msgLen += n
	if limit := in.limit(); limit > 0 && in.msgLen > uint64(limit) {
		return &Violation{CodeTooBig, "size"}
	}
	if in.opcode == 0 {
		in.maskPos = 0 // each frame has its own mask
	}
	return nil
}

// limit is the message size cap, including the bound on a held message.
func (in *Inspector) limit() int {
	if in.holding && (in.lim.MaxMessage == 0 || in.lim.MaxMessage > holdMax) {
		return holdMax
	}
	return in.lim.MaxMessage
}

func (in *Inspector) rate() *Violation {
	if in.lim.PerSecond == 0 {
		return nil
	}
	now := in.now()
	if now.Sub(in.window) >= time.Second {
		in.window, in.count = now, 0
	}
	in.count++
	if in.count > in.lim.PerSecond {
		return &Violation{CodePolicy, "rate"}
	}
	return nil
}

// endFrame runs once a frame's payload is complete.
func (in *Inspector) endFrame() *Violation {
	if in.opcode > 2 || !in.fin {
		return nil
	}
	in.inMsg = false
	if !in.holding {
		return nil
	}
	if reason := in.lim.Check(in.msg); reason != "" {
		in.msg = nil
		return &Violation{CodePolicy, reason}
	}
	in.holding = false
	return nil
}

// release moves a held message that passed its check to out.
func (in *Inspector) release(out []byte) []byte {
	if in.holding || in.hold == nil {
		return out
	}
	out = append(out, in.hold...)
	in.hold, in.msg = nil, nil
	return out
}

// ErrViolation ends the proxy's copy to the backend, which then closes both
// connections.
var ErrViolation = errors.New("websocket: inspection violation")

// Conn wraps the client side of an upgraded connection. Read runs the
// client's bytes through an Inspector; Write tracks the backend's frame
// boundaries so a close frame is never put in the middle of one.
type Conn struct {
	net.Conn
	in      *Inspector
	enforce bool
	report  func(Violation)

	pending []byte
	err     error
	buf     []byte

	wmu    sync.Mutex
	server frameEnds
	closed bool
}

// Wrap returns c inspected with lim. report is called once, for the first
// violation; with enforce the client then gets a close frame with its code
// and both connections close, otherwise inspection stops and traffic flows.
func Wrap(c net.Conn, lim Limits, enforce bool, report func(Violation)) *Conn {
	return &Conn{Conn: c, in: New(lim), enforce: enforce, report: report, buf: make([]byte, 32<<10)}
}

func (c *Conn) Read(p []byte) (int, error) {
	for len(c.pending) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		if c.in == nil { // log mode after a violation: pass through
			return c.Conn.Read(p)
		}
		n, err := c.Conn.Read(c.buf)
		out, v := c.in.Feed(c.buf[:n])
		c.pending = out
		if v != nil {
			c.violate(*v)
		}
		if err != nil && c.err == nil {
			c.err = err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *Conn) violate(v Violation) {
	c.report(v)
	if !c.enforce {
		// Inspection stops; everything goes on as it was.
		c.pending = append(c.pending, c.in.rest...)
		c.in = nil
		return
	}
	c.err = ErrViolation
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if !c.closed && c.server.atBoundary() {
		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = c.Conn.Write(closeFrame(v))
	}
	c.closed = true
}

func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	c.server.feed(p)
	return c.Conn.Write(p)
}

// closeFrame is an unmasked server close frame with v's code and reason.
func closeFrame(v Violation) []byte {
	reason := v.Reason
	if len(reason) > 120 {
		reason = reason[:120]
	}
	f := []byte{0x88, byte(2 + len(reason)), 0, 0}    //nolint:gosec // G115: reason is cut to 120 bytes above
	binary.BigEndian.PutUint16(f[2:], uint16(v.Code)) //nolint:gosec // G115: close codes are 1002-1009
	return append(f, reason...)
}

// frameEnds tracks where the server's (unmasked) frames end.
type frameEnds struct {
	hdr    []byte
	remain uint64
}

func (f *frameEnds) atBoundary() bool { return f.remain == 0 && len(f.hdr) == 0 }

func (f *frameEnds) feed(b []byte) {
	for len(b) > 0 {
		if f.remain > 0 {
			n := min(uint64(len(b)), f.remain)
			b, f.remain = b[n:], f.remain-n
			continue
		}
		f.hdr = append(f.hdr, b[0])
		b = b[1:]
		if len(f.hdr) < 2 {
			continue
		}
		need, n := 2, uint64(f.hdr[1]&0x7f)
		switch n {
		case 126:
			need = 4
		case 127:
			need = 10
		}
		if f.hdr[1]&0x80 != 0 {
			need += 4
		}
		if len(f.hdr) < need {
			continue
		}
		switch n {
		case 126:
			n = uint64(binary.BigEndian.Uint16(f.hdr[2:]))
		case 127:
			n = binary.BigEndian.Uint64(f.hdr[2:])
		}
		f.remain, f.hdr = n, f.hdr[:0]
	}
}

// Action is the log action for v: ws_violation:<reason>, with :log
// appended when not enforced.
func Action(v Violation, enforce bool) string {
	a := "ws_violation:" + v.Reason
	if !enforce {
		a += ":log"
	}
	return a
}

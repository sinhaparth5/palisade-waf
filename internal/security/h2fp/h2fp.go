// Package h2fp computes the Akamai HTTP/2 fingerprint of a client (issue
// #401; Shuster, "Passive Fingerprinting of HTTP/2 Clients", Black Hat EU
// 2017) from its connection preface: SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo
// headers, e.g. Chrome's "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p".
//
// Conn sits between the TLS connection and net/http and reads along: it
// sees the bytes the server reads, never adds or holds any, so nothing has
// to be replayed. On an HTTP/1.1 connection (and so a WebSocket) it stops
// at the first bytes, which aren't the HTTP/2 preface, and only passes
// reads through after that.
package h2fp

import (
	"cmp"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http2/hpack"
)

const (
	preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	// maxRead caps the bytes parsed before giving up on a fingerprint.
	maxRead = 64 << 10

	frameHeaders      = 0x1
	framePriority     = 0x2
	frameSettings     = 0x4
	frameWindowUpdate = 0x8
	frameContinuation = 0x9

	flagAck        = 0x1
	flagEndHeaders = 0x4
	flagPadded     = 0x8
	flagPriority   = 0x20
)

// connStore maps "host:port" to the connection's fingerprint, like
// ja4's store; forgetConn deletes it when the connection ends.
var connStore sync.Map

// Get returns the fingerprint stored for remoteAddr, or "".
func Get(remoteAddr string) string {
	v, _ := connStore.Load(remoteAddr)
	s, _ := v.(string)
	return s
}

// Delete forgets remoteAddr's fingerprint.
func Delete(remoteAddr string) { connStore.Delete(remoteAddr) }

// Conn is a TLS connection that fingerprints the HTTP/2 preface it reads.
// It keeps ConnectionState, so the HTTP/2 server still sets r.TLS.
type Conn struct {
	*tls.Conn
	p Parser
}

// NewConn wraps c.
func NewConn(c *tls.Conn) *Conn { return &Conn{Conn: c} }

func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && !c.p.Done() {
		if c.p.Feed(b[:n]); c.p.Done() && c.p.FP != "" {
			connStore.Store(c.RemoteAddr().String(), c.p.FP)
		}
	}
	return n, err
}

// Parser reads an HTTP/2 client preface fed to it in pieces. Done is set
// once it has the first request's headers (FP filled in) or gave up (FP "").
type Parser struct {
	buf       []byte // bytes read but not yet consumed
	read      int
	done      bool
	pre       bool // preface consumed
	sawSet    bool
	settings  []string
	window    string
	priority  []string
	inHeaders bool
	block     []byte // the first HEADERS frame's header block so far
	FP        string
}

// Done reports whether the parser has finished.
func (p *Parser) Done() bool { return p.done }

// Feed adds b to what has been read.
func (p *Parser) Feed(b []byte) {
	if p.done {
		return
	}
	if p.read += len(b); p.read > maxRead {
		p.stop()
		return
	}
	p.buf = append(p.buf, b...)
	for !p.done {
		if !p.pre {
			if len(p.buf) < len(preface) {
				if !strings.HasPrefix(preface, string(p.buf)) {
					p.stop()
				}
				return
			}
			if string(p.buf[:len(preface)]) != preface {
				p.stop()
				return
			}
			p.buf, p.pre = p.buf[len(preface):], true
			continue
		}
		if len(p.buf) < 9 {
			return
		}
		n := int(p.buf[0])<<16 | int(p.buf[1])<<8 | int(p.buf[2])
		if len(p.buf) < 9+n {
			return // maxRead stops an oversized frame
		}
		typ, flags := p.buf[3], p.buf[4]
		stream := binary.BigEndian.Uint32(p.buf[5:9]) & 0x7fffffff
		payload := p.buf[9 : 9+n]
		p.buf = p.buf[9+n:]
		p.frame(typ, flags, stream, payload)
	}
}

func (p *Parser) stop() {
	p.done, p.buf, p.block = true, nil, nil
}

func (p *Parser) frame(typ, flags byte, stream uint32, b []byte) {
	if p.inHeaders && typ != frameContinuation {
		p.stop() // a protocol error: the server will close the connection
		return
	}
	switch typ {
	case frameSettings:
		if stream != 0 || flags&flagAck != 0 || len(b)%6 != 0 || p.sawSet {
			return
		}
		p.sawSet = true
		for ; len(b) >= 6; b = b[6:] {
			p.settings = append(p.settings, strconv.Itoa(int(binary.BigEndian.Uint16(b)))+":"+strconv.FormatUint(uint64(binary.BigEndian.Uint32(b[2:])), 10))
		}
	case frameWindowUpdate:
		if stream == 0 && len(b) == 4 && p.window == "" {
			p.window = strconv.FormatUint(uint64(binary.BigEndian.Uint32(b)&0x7fffffff), 10)
		}
	case framePriority:
		if len(b) == 5 && len(p.priority) < 32 {
			p.priority = append(p.priority, priority(stream, b))
		}
	case frameHeaders:
		if flags&flagPadded != 0 {
			if len(b) < 1 || int(b[0]) >= len(b) {
				p.stop()
				return
			}
			b = b[1 : len(b)-int(b[0])]
		}
		if flags&flagPriority != 0 {
			if len(b) < 5 {
				p.stop()
				return
			}
			b = b[5:]
		}
		p.inHeaders = true
		p.headers(flags, b)
	case frameContinuation:
		if p.inHeaders {
			p.headers(flags, b)
		}
	}
}

// priority is one PRIORITY frame: stream:exclusive:dependency:weight, with
// the weight 1-256 as the paper writes it (the wire carries weight-1).
func priority(stream uint32, b []byte) string {
	dep := binary.BigEndian.Uint32(b)
	excl := dep >> 31
	return strconv.FormatUint(uint64(stream), 10) + ":" + strconv.FormatUint(uint64(excl), 10) + ":" +
		strconv.FormatUint(uint64(dep&0x7fffffff), 10) + ":" + strconv.Itoa(int(b[4])+1)
}

var pseudo = map[string]string{":method": "m", ":authority": "a", ":scheme": "s", ":path": "p"}

func (p *Parser) headers(flags byte, b []byte) {
	p.block = append(p.block, b...)
	if flags&flagEndHeaders == 0 {
		return
	}
	dec := hpack.NewDecoder(4096, nil)
	dec.SetMaxStringLength(16 << 10)
	fields, err := dec.DecodeFull(p.block)
	if err != nil {
		p.stop()
		return
	}
	var order []string
	for _, f := range fields {
		if c, ok := pseudo[f.Name]; ok {
			order = append(order, c)
		}
	}
	window, prio := cmp.Or(p.window, "00"), "0"
	if len(p.priority) > 0 {
		prio = strings.Join(p.priority, ",")
	}
	p.FP = strings.Join(p.settings, ";") + "|" + window + "|" + prio + "|" + strings.Join(order, ",")
	p.stop()
}

// Listener wraps the connections ln accepts in Conn. ln must hand out
// *tls.Conn (tls.NewListener); anything else is passed through. net/http
// sees a TLS connection by its HandshakeContext and ConnectionState, which
// Conn keeps, and serves HTTP/2 on it with its own server, so its HTTP/2
// settings and graceful shutdown are unchanged.
func Listener(ln net.Listener) net.Listener { return listener{ln} }

type listener struct{ net.Listener }

func (l listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*tls.Conn); ok {
		return NewConn(tc), nil
	}
	return c, err
}

// PairKey is the JA4 reputation key for a JA4 and HTTP/2 fingerprint seen
// together: the JA4, then a short hash of the HTTP/2 one.
func PairKey(ja4, fp string) string {
	sum := sha256.Sum256([]byte(fp))
	return ja4 + "|h2:" + hex.EncodeToString(sum[:8])
}

// browserOrders are the pseudo-header orders each browser engine's HTTP/2
// stack sends (Akamai's paper and later captures; Safari changed order in
// newer releases, so both are accepted).
var browserOrders = map[string][]string{
	"chromium": {"m,a,s,p"},
	"firefox":  {"m,p,a,s"},
	"safari":   {"m,s,p,a", "m,s,a,p"},
}

// Mismatch reports whether ua names a browser whose HTTP/2 stack sends the
// pseudo headers in another order than fp shows: a script with a browser's
// User-Agent (Go's client sends a,m,p,s). False when ua names no browser or
// fp is empty.
func Mismatch(ua, fp string) bool {
	i := strings.LastIndexByte(fp, '|')
	if i < 0 || i == len(fp)-1 {
		return false
	}
	engine := ""
	switch {
	case strings.Contains(ua, "CriOS/"), strings.Contains(ua, "FxiOS/"), strings.Contains(ua, "EdgiOS/"):
		engine = "safari" // every iOS browser runs WebKit's stack
	case strings.Contains(ua, "Firefox/"):
		engine = "firefox"
	case strings.Contains(ua, "Chrome/"), strings.Contains(ua, "Chromium/"):
		engine = "chromium"
	case strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/"):
		engine = "safari"
	default:
		return false
	}
	order := fp[i+1:]
	for _, o := range browserOrders[engine] {
		if o == order {
			return false
		}
	}
	return true
}

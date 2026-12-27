// Package mqtt reads MQTT 3.1, 3.1.1 and 5 control packets (issue #406) far
// enough for the proxy in front of a broker to refuse malformed ones: the
// fixed header and remaining length of every packet, and the variable header
// and payload of what a client sends. It never builds packets beyond the
// CONNACK a refusal needs.
package mqtt

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Control packet types.
const (
	CONNECT     = 1
	CONNACK     = 2
	PUBLISH     = 3
	PUBACK      = 4
	PUBREC      = 5
	PUBREL      = 6
	PUBCOMP     = 7
	SUBSCRIBE   = 8
	SUBACK      = 9
	UNSUBSCRIBE = 10
	UNSUBACK    = 11
	PINGREQ     = 12
	PINGRESP    = 13
	DISCONNECT  = 14
	AUTH        = 15
)

// MaxRemaining is the largest remaining length four bytes can encode.
const MaxRemaining = 268435455

var (
	// ErrMalformed is any packet that breaks the protocol.
	ErrMalformed = errors.New("malformed packet")
	// ErrTooLarge is a packet over the caller's size limit.
	ErrTooLarge = errors.New("packet too large")
)

// Header is a packet's fixed header.
type Header struct {
	Type, Flags byte
	Remaining   int
	Raw         []byte // the fixed header bytes as read
}

// ReadHeader reads one fixed header. A remaining length over max is
// ErrTooLarge, with the header still returned.
func ReadHeader(r *bufio.Reader, max int) (Header, error) {
	b, err := r.ReadByte()
	if err != nil {
		return Header{}, err
	}
	h := Header{Type: b >> 4, Flags: b & 0x0f, Raw: []byte{b}}
	mult := 1
	for i := 0; ; i++ {
		if i == 4 {
			return h, ErrMalformed
		}
		c, err := r.ReadByte()
		if err != nil {
			return h, unexpected(err)
		}
		h.Raw = append(h.Raw, c)
		h.Remaining += int(c&0x7f) * mult
		if c&0x80 == 0 {
			break
		}
		mult *= 128
	}
	if h.Type == 0 || !flagsOK(h.Type, h.Flags) {
		return h, ErrMalformed
	}
	if h.Remaining > max {
		return h, ErrTooLarge
	}
	return h, nil
}

// ReadPacket reads a whole packet: the fixed header and its body.
func ReadPacket(r *bufio.Reader, max int) (Header, []byte, error) {
	h, err := ReadHeader(r, max)
	if err != nil {
		return h, nil, err
	}
	body := make([]byte, h.Remaining)
	if _, err := io.ReadFull(r, body); err != nil {
		return h, nil, unexpected(err)
	}
	return h, body, nil
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func flagsOK(t, f byte) bool {
	switch t {
	case PUBLISH:
		return f>>1&3 != 3 // QoS 3 is reserved
	case PUBREL, SUBSCRIBE, UNSUBSCRIBE:
		return f == 2
	}
	return f == 0
}

// Connect is what the proxy needs from a CONNECT.
type Connect struct {
	Version   byte // 3 (3.1), 4 (3.1.1) or 5
	KeepAlive int  // seconds, 0 = none
	ClientID  string
	Username  string
}

// Proto names the version for the request log.
func (c Connect) Proto() string {
	switch c.Version {
	case 3:
		return "MQTT/3.1"
	case 4:
		return "MQTT/3.1.1"
	}
	return "MQTT/5"
}

// reader walks a packet body; any read past its end fails the packet.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) n(k int) []byte {
	if r.bad || k < 0 || k > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:k]
	r.b = r.b[k:]
	return out
}

func (r *reader) byte() byte {
	if b := r.n(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) u16() int {
	if b := r.n(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}

func (r *reader) binary() []byte { return r.n(r.u16()) }

// str is a UTF-8 string: well formed, no U+0000.
func (r *reader) str() string {
	b := r.binary()
	if !utf8.Valid(b) || strings.ContainsRune(string(b), 0) {
		r.bad = true
	}
	return string(b)
}

func (r *reader) varint() int {
	v, mult := 0, 1
	for range 4 {
		c := r.byte()
		v += int(c&0x7f) * mult
		if c&0x80 == 0 {
			return v
		}
		mult *= 128
	}
	r.bad = true
	return 0
}

// publishProps reads a PUBLISH's MQTT 5 properties and returns its topic
// alias, 0 if none. An unknown property id is malformed.
func (r *reader) publishProps() int {
	p := &reader{b: r.n(r.varint())}
	alias := 0
	for len(p.b) > 0 && !p.bad {
		switch id := p.varint(); id {
		case 0x01:
			p.n(1)
		case 0x02:
			p.n(4)
		case 0x23:
			if alias = p.u16(); alias == 0 {
				p.bad = true
			}
		case 0x03, 0x08, 0x09:
			p.binary()
		case 0x0b:
			p.varint()
		case 0x26:
			p.binary()
			p.binary()
		default:
			p.bad = true
		}
	}
	if p.bad {
		r.bad = true
	}
	return alias
}

// props skips MQTT 5 properties.
func (r *reader) props(v byte) {
	if v == 5 {
		r.n(r.varint())
	}
}

func (r *reader) done() error {
	if r.bad || len(r.b) != 0 {
		return ErrMalformed
	}
	return nil
}

// ParseConnect reads a CONNECT body.
func ParseConnect(body []byte) (Connect, error) {
	r := &reader{b: body}
	name := r.str()
	c := Connect{Version: r.byte()}
	if r.bad {
		return c, ErrMalformed
	}
	switch {
	case name == "MQIsdp" && c.Version == 3, name == "MQTT" && (c.Version == 4 || c.Version == 5):
	default:
		return c, ErrMalformed
	}
	flags := r.byte()
	will, willQoS := flags&0x04 != 0, flags>>3&3
	if flags&1 != 0 || willQoS == 3 || (!will && (willQoS != 0 || flags&0x20 != 0)) {
		return c, ErrMalformed
	}
	user, pass := flags&0x80 != 0, flags&0x40 != 0
	if pass && !user && c.Version < 5 {
		return c, ErrMalformed
	}
	c.KeepAlive = r.u16()
	r.props(c.Version)
	c.ClientID = r.str()
	if will {
		r.props(c.Version)
		if t := r.str(); !r.bad && !validTopic(t) {
			return c, ErrMalformed
		}
		r.binary()
	}
	if user {
		c.Username = r.str()
	}
	if pass {
		r.binary()
	}
	return c, r.done()
}

// Info is what the proxy needs from a client's packet.
type Info struct {
	QoS      byte // PUBLISH
	Retain   bool
	PacketID int
	Topic    string // "" with Alias set: an MQTT 5 topic alias
	Alias    int
	Payload  []byte   // PUBLISH, a slice of the body
	Filters  []Filter // SUBSCRIBE, UNSUBSCRIBE
}

// Filter is one topic filter of a SUBSCRIBE or UNSUBSCRIBE.
type Filter struct {
	Topic string
	Opt   int // index of its options byte in the body; -1 in an UNSUBSCRIBE
}

// Check validates a packet a client sent after its CONNECT and returns what
// the ACL needs from a PUBLISH, SUBSCRIBE or UNSUBSCRIBE and the packet id
// of an acknowledgement.
func Check(h Header, body []byte, version byte) (Info, error) {
	r := &reader{b: body}
	switch h.Type {
	case PUBLISH:
		p := Info{QoS: h.Flags >> 1 & 3, Retain: h.Flags&1 != 0, Topic: r.str()}
		if p.QoS == 0 && h.Flags&8 != 0 { // DUP on QoS 0
			return p, ErrMalformed
		}
		if p.QoS > 0 {
			if p.PacketID = r.u16(); p.PacketID == 0 {
				return p, ErrMalformed
			}
		}
		if version == 5 {
			p.Alias = r.publishProps()
		}
		// An empty topic is a topic alias in MQTT 5.
		if r.bad || (p.Topic == "" && p.Alias == 0) || (p.Topic != "" && !validTopic(p.Topic)) {
			return p, ErrMalformed
		}
		p.Payload = r.b
		return p, nil
	case PUBACK, PUBREC, PUBREL, PUBCOMP:
		info := Info{PacketID: r.u16()}
		if info.PacketID == 0 {
			return info, ErrMalformed
		}
		if version == 5 && len(r.b) > 0 {
			r.byte()
			if len(r.b) > 0 {
				r.props(version)
			}
		}
		return info, r.done()
	case SUBSCRIBE, UNSUBSCRIBE:
		info := Info{PacketID: r.u16()}
		if info.PacketID == 0 {
			return info, ErrMalformed
		}
		r.props(version)
		if r.bad || len(r.b) == 0 {
			return info, ErrMalformed
		}
		for len(r.b) > 0 {
			f := Filter{Topic: r.str(), Opt: -1}
			if h.Type == SUBSCRIBE {
				f.Opt = len(body) - len(r.b)
				opt := r.byte()
				if opt&3 == 3 || (version < 5 && opt > 2) || (version == 5 && (opt&0xc0 != 0 || opt>>4&3 == 3)) {
					return info, ErrMalformed
				}
			}
			if r.bad || !ValidFilter(f.Topic) {
				return info, ErrMalformed
			}
			info.Filters = append(info.Filters, f)
		}
		return info, nil
	case PINGREQ:
	case DISCONNECT:
		if version == 5 && len(r.b) > 0 {
			r.byte()
			if len(r.b) > 0 {
				r.props(version)
			}
		}
	case AUTH:
		if version < 5 {
			return Info{}, ErrMalformed
		}
		if len(r.b) > 0 {
			r.byte()
			if len(r.b) > 0 {
				r.props(version)
			}
		}
	default: // CONNECT again, or a packet only a server sends
		return Info{}, ErrMalformed
	}
	return Info{}, r.done()
}

// FromServer reports whether a broker may send packet type t.
func FromServer(t, version byte) bool {
	switch t {
	case CONNACK, PUBLISH, PUBACK, PUBREC, PUBREL, PUBCOMP, SUBACK, UNSUBACK, PINGRESP:
		return true
	case DISCONNECT, AUTH:
		return version == 5
	}
	return false
}

func validTopic(t string) bool {
	return t != "" && len(t) <= 65535 && !strings.ContainsAny(t, "+#")
}

// ValidFilter reports whether f is a valid topic filter: '#' only as the
// whole last level, '+' only as a whole level.
func ValidFilter(f string) bool {
	if f == "" {
		return false
	}
	levels := strings.Split(f, "/")
	for i, l := range levels {
		if strings.Contains(l, "#") && (l != "#" || i != len(levels)-1) {
			return false
		}
		if strings.Contains(l, "+") && l != "+" {
			return false
		}
	}
	return true
}

// Refusal is a CONNACK that refuses the connection: for MQTT 5 the reason
// code v5, else the 3.1.1 return code v3.
func Refusal(version, v3, v5 byte) []byte {
	if version == 5 {
		return []byte{CONNACK << 4, 3, 0, v5, 0}
	}
	return []byte{CONNACK << 4, 2, 0, v3}
}

// CONNACK codes a refusal uses.
const (
	V3Unavailable    = 0x03
	V3BadClientID    = 0x02
	V3NotAuthorized  = 0x05
	V5BadClientID    = 0x85
	V5NotAuthorized  = 0x87
	V5QuotaExceeded  = 0x97
	V5PayloadInvalid = 0x99
	V5Unavailable    = 0x88
	V5TooLarge       = 0x95
	V5ConnRate       = 0x9f // connection rate exceeded
)

// AckID reads the packet id of a PUBACK or PUBCOMP body.
func AckID(body []byte) int {
	if len(body) < 2 {
		return 0
	}
	return int(binary.BigEndian.Uint16(body))
}

var typeNames = [16]string{"reserved", "connect", "connack", "publish", "puback", "pubrec", "pubrel", "pubcomp", "subscribe", "suback", "unsubscribe", "unsuback", "pingreq", "pingresp", "disconnect", "auth"}

// TypeName names a packet type for logs and metric labels.
func TypeName(t byte) string { return typeNames[t&0x0f] }

// Encode builds a packet from its first byte and body.
func Encode(first byte, body []byte) []byte {
	out := []byte{first}
	for n := len(body); ; {
		c := byte(n % 128)
		if n /= 128; n > 0 {
			c |= 0x80
		}
		out = append(out, c)
		if n == 0 {
			break
		}
	}
	return append(out, body...)
}

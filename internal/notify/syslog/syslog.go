// Package syslog sends security events to a SIEM as RFC 5424 syslog
// messages (issue #402): over UDP, TCP or TCP+TLS, one JSON message per
// request, the body either the webhook's RequestLog JSON or an OCSF HTTP
// Activity event.
package syslog

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"palisade/internal/notify/metrics"
	"palisade/internal/security/egress"
	"palisade/internal/storage"
)

const (
	queueSize   = 1000
	timeout     = 5 * time.Second
	retryAfter  = 5 * time.Second // after a failed dial, drop instead of redialing per message
	facility    = 16              // local0
	sevWarning  = 4
	sevNotice   = 5
	sevInfo     = 6
	maxHostname = 255
)

// Sender delivers queued entries on one goroutine. Push never blocks: a full
// queue, an unreachable collector or a failed write drops the message and
// counts it in palisade_syslog_dropped_total.
type Sender struct {
	network, addr, host string // host = TLS server name; "" = no TLS
	ocsf, all           bool
	hostname            string
	roots               *x509.CertPool // nil = system roots; tests set it
	pid                 string

	queue chan storage.RequestLog
	stop  chan struct{}
	done  chan struct{}
	once  sync.Once

	conn     net.Conn
	lastFail time.Time
}

// New parses target (udp://host[:514], tcp://host[:514] or
// tcp+tls://host[:6514]) and starts the sender. ocsf picks the OCSF body,
// all sends allowed requests too.
func New(target string, ocsf, all bool) (*Sender, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("syslog: %w", err)
	}
	s := &Sender{ocsf: ocsf, all: all, pid: strconv.Itoa(os.Getpid()), hostname: hostname()}
	port := "514"
	switch u.Scheme {
	case "udp", "tcp":
		s.network = u.Scheme
	case "tcp+tls":
		s.network, s.host, port = "tcp", u.Hostname(), "6514"
	default:
		return nil, fmt.Errorf("syslog: scheme %q, want udp, tcp or tcp+tls", u.Scheme)
	}
	if u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return nil, fmt.Errorf("syslog: want scheme://host[:port], got %q", target)
	}
	if p := u.Port(); p != "" {
		port = p
	}
	s.addr = net.JoinHostPort(u.Hostname(), port)
	s.queue = make(chan storage.RequestLog, queueSize)
	s.stop = make(chan struct{})
	s.done = make(chan struct{})
	go s.run()
	return s, nil
}

// Push queues entry if it is a security event (blocked, or any action:
// challenges and log-mode findings), or any entry with all set.
func (s *Sender) Push(entry storage.RequestLog) {
	if !s.all && !entry.Blocked && entry.Action == "" {
		return
	}
	select {
	case s.queue <- entry:
	default:
		metrics.SyslogDropped.Inc()
	}
}

// Close sends what is still queued (for at most the write timeout per
// message) and closes the connection. Pushes after Close are dropped.
func (s *Sender) Close() {
	s.once.Do(func() { close(s.stop) })
	<-s.done
}

func (s *Sender) run() {
	defer close(s.done)
	defer func() {
		if s.conn != nil {
			s.conn.Close()
		}
	}()
	for {
		select {
		case e := <-s.queue:
			s.send(e)
		case <-s.stop:
			for {
				select {
				case e := <-s.queue:
					s.send(e)
				default:
					return
				}
			}
		}
	}
}

func (s *Sender) send(e storage.RequestLog) {
	msg, err := s.Format(e)
	if err == nil {
		err = s.write(msg)
	}
	if err != nil {
		metrics.SyslogDropped.Inc()
	}
}

func (s *Sender) write(msg []byte) error {
	if s.conn == nil {
		if time.Since(s.lastFail) < retryAfter {
			return errors.New("collector down")
		}
		c, err := s.dial()
		if err != nil {
			s.lastFail = time.Now()
			log.Printf("syslog: %v", err)
			return err
		}
		s.conn = c
	}
	if s.network == "tcp" { // RFC 6587 octet counting, as RFC 5425 requires for TLS
		msg = append(strconv.AppendInt(nil, int64(len(msg)), 10), append([]byte{' '}, msg...)...)
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := s.conn.Write(msg); err != nil {
		log.Printf("syslog: %v", err)
		s.conn.Close()
		s.conn = nil
		s.lastFail = time.Now()
		return err
	}
	return nil
}

func (s *Sender) dial() (net.Conn, error) {
	d := egress.Dialer(timeout)
	if s.host == "" {
		return d.Dial(s.network, s.addr) //nolint:noctx // background sender, bounded by the dialer timeout
	}
	td := &tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: s.host, RootCAs: s.roots, MinVersion: tls.VersionTLS12}}
	return td.Dial("tcp", s.addr) //nolint:noctx // background sender, bounded by the dialer timeout
}

// Format renders entry as one RFC 5424 message without transport framing:
// <PRI>1 TIMESTAMP HOSTNAME palisade PROCID MSGID - JSON.
func (s *Sender) Format(e storage.RequestLog) ([]byte, error) {
	var body []byte
	var err error
	if s.ocsf {
		body, err = json.Marshal(OCSF(e))
	} else {
		body, err = json.Marshal(e) // the generic webhook's fields: no headers, cookies or matched values
	}
	if err != nil {
		return nil, err
	}
	sev, msgID := sevInfo, "request"
	switch {
	case e.Blocked:
		sev, msgID = sevWarning, "blocked"
	case e.Action != "":
		sev, msgID = sevNotice, "event"
	}
	ts := e.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	head := fmt.Sprintf("<%d>1 %s %s palisade %s %s - ", facility*8+sev, ts.UTC().Format("2006-01-02T15:04:05.000000Z"), s.hostname, s.pid, msgID)
	return append([]byte(head), body...), nil
}

// hostname is the RFC 5424 HOSTNAME field: printable ASCII without spaces,
// or "-".
func hostname() string {
	h, _ := os.Hostname()
	h = strings.Map(func(r rune) rune {
		if r < 33 || r > 126 {
			return -1
		}
		return r
	}, h)
	if h == "" {
		return "-"
	}
	return h[:min(len(h), maxHostname)]
}

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/url"
	"sync"
	"time"

	"palisade/internal/notify/metrics"
	"palisade/internal/security/egress"
	ja4pkg "palisade/internal/security/ja4"
	"palisade/internal/security/mqtt"
	"palisade/internal/security/ratelimit"
	"palisade/internal/storage"
)

// MQTT proxy (issue #406): each connection goes through the IP and geo
// checks, its CONNECT is checked against the service's limits, and then
// every packet is parsed on its way through. Palisade is not a broker.

// mqttConnectTimeout is how long a client has to send its CONNECT.
var mqttConnectTimeout = 10 * time.Second

// mqttDefaultMaxPacket is the packet size limit when the service sets none.
const mqttDefaultMaxPacket = 256 << 10

// MQTTServer serves one MQTT or MQTTS listener.
type MQTTServer struct {
	h      *Handler
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
}

// NewMQTTServer serves ln; conf nil is plain MQTT, else MQTTS with conf.
func (h *Handler) NewMQTTServer(ln net.Listener, conf *tls.Config) *MQTTServer {
	if conf != nil {
		ln = tls.NewListener(ln, conf)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &MQTTServer{h: h, ln: ln, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{}}
}

// Serve accepts connections until Close.
func (s *MQTTServer) Serve() error {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		s.mu.Lock()
		if s.ctx.Err() != nil {
			s.mu.Unlock()
			c.Close()
			return nil
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		go func() {
			s.h.serveMQTT(s.ctx, c)
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		}()
	}
}

// Shutdown closes the listener and every connection: MQTT connections live
// for hours, so there is nothing to drain.
func (s *MQTTServer) Shutdown(context.Context) error { return s.Close() }

// Close closes the listener and every open connection.
func (s *MQTTServer) Close() error {
	s.mu.Lock()
	s.cancel()
	err := s.ln.Close()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	return err
}

// mqttLimiters holds one CONNECT limiter per service, rebuilt when its rate
// changes; outside the registry so a reload keeps the buckets.
type mqttLimiters struct {
	mu sync.Mutex
	m  map[int]mqttLimiter
}

type mqttLimiter struct {
	perMin int
	l      *ratelimit.Limiter
}

func (ls *mqttLimiters) allow(id, perMin int, key string) bool {
	ls.mu.Lock()
	cur, ok := ls.m[id]
	if !ok || cur.perMin != perMin {
		if ok {
			cur.l.Stop()
		}
		// A burst of the whole minute: a fleet reconnecting after an outage
		// spreads out, a flood from one client does not.
		cur = mqttLimiter{perMin, ratelimit.NewWithParams(float64(perMin)/60, perMin)}
		if ls.m == nil {
			ls.m = map[int]mqttLimiter{}
		}
		ls.m[id] = cur
	}
	ls.mu.Unlock()
	return cur.l.Allow(key).Allowed
}

// mqttConn is what the log rows of one connection share.
type mqttConn struct {
	h                     *Handler
	start                 time.Time
	app, ip, country, sni string
	host, reqID           string
	tlsVer, tlsCipher     string
	asn                   uint
	org, ja4              string
	connect               mqtt.Connect
}

// log writes one row. It skips writeLog's HTTP request counter: these are
// not HTTP requests, and palisade_mqtt_* counts them.
func (m *mqttConn) log(status int, blocked bool, action string) {
	m.logTopic(status, blocked, action, "")
}

// logTopic is log with the topic or filter a refusal was about.
func (m *mqttConn) logTopic(status int, blocked bool, action, topic string) {
	if action != "mqtt_connect" {
		metrics.MQTTRefused.WithLabelValues(m.app, action).Inc()
	}
	if m.h.db == nil {
		return
	}
	proto, query := "MQTT", ""
	if m.connect.Version != 0 {
		proto = m.connect.Proto()
		query = "client_id=" + url.QueryEscape(m.connect.ClientID)
		if m.connect.Username != "" {
			query += "&username=" + url.QueryEscape(m.connect.Username)
		}
	}
	if topic != "" {
		query += "&topic=" + url.QueryEscape(topic)
	}
	m.h.db.QueueRequest(storage.RequestLog{
		Timestamp:  time.Now().UTC(),
		AppName:    m.app,
		RealIP:     m.ip,
		Country:    m.country,
		Method:     "CONNECT",
		Host:       m.host,
		Path:       "/",
		Query:      query,
		Status:     status,
		Blocked:    blocked,
		Action:     action,
		Duration:   time.Since(m.start).Milliseconds(),
		RequestID:  m.reqID,
		Proto:      proto,
		TLSVersion: m.tlsVer,
		TLSCipher:  m.tlsCipher,
		TLSSNI:     m.sni,
		ASN:        m.asn,
		Org:        m.org,
		JA4:        m.ja4,
	})
}

func (h *Handler) serveMQTT(ctx context.Context, c net.Conn) {
	defer c.Close()
	remote := c.RemoteAddr().String()
	m := &mqttConn{h: h, start: time.Now(), ip: socketPeerIP(remote), reqID: generateRequestID(), app: unmatchedHostAppName}
	if tc, ok := c.(*tls.Conn); ok {
		defer ja4pkg.Delete(remote)
		_ = tc.SetDeadline(time.Now().Add(mqttConnectTimeout))
		if err := tc.HandshakeContext(ctx); err != nil {
			return
		}
		st := tc.ConnectionState()
		m.sni, m.tlsVer, m.tlsCipher = st.ServerName, tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite)
		m.ja4 = ja4pkg.Get(remote)
	}
	svc, found := h.registry.MQTTService(m.sni)
	if found {
		m.app, m.host = svc.Name, svc.Host
	}
	if m.sni != "" {
		m.host = m.sni
	}
	m.asn, m.org = h.asnLookup.LookupForConn(remote, m.ip)
	blockedByGeo, geoReason, country := h.geoBl.Check(remote, m.ip, m.app)
	m.country = country

	// The same early stages as HTTP, before a byte of MQTT is read.
	trusted := h.registry.Trusted(m.ip)
	if !trusted {
		if blocked, reason := h.ipbl.Check(m.ip, m.app); blocked {
			metrics.IPBlockedTotal.WithLabelValues(m.app).Inc()
			m.log(403, true, reason)
			return
		}
		if blockedByGeo {
			metrics.GeoBlockedTotal.WithLabelValues(m.app, country).Inc()
			m.log(403, true, geoReason)
			return
		}
	}
	if !found {
		m.log(404, true, "mqtt_refused:no_service")
		return
	}
	cfg := svc.MQTT
	maxPacket := mqttDefaultMaxPacket
	if cfg.MaxPacketKiB > 0 {
		maxPacket = cfg.MaxPacketKiB << 10
	}

	_ = c.SetDeadline(time.Now().Add(mqttConnectTimeout))
	in := bufio.NewReader(c)
	hdr, body, err := mqtt.ReadPacket(in, maxPacket)
	if err != nil {
		var ne net.Error
		switch {
		case errors.Is(err, io.EOF):
			// Closed before sending anything: a port check.
		case errors.As(err, &ne) && ne.Timeout():
			m.log(408, true, "mqtt_refused:connect_timeout")
		case errors.Is(err, mqtt.ErrTooLarge):
			m.log(413, true, "mqtt_violation:packet_size")
		default:
			m.log(400, true, "mqtt_malformed:connect")
		}
		return
	}
	if hdr.Type != mqtt.CONNECT {
		m.log(400, true, "mqtt_malformed:connect")
		return
	}
	if m.connect, err = mqtt.ParseConnect(body); err != nil {
		m.log(400, true, "mqtt_malformed:connect")
		return
	}
	refuse := func(status int, action string, v3, v5 byte) {
		_, _ = c.Write(mqtt.Refusal(m.connect.Version, v3, v5))
		m.log(status, true, action)
	}
	if !trusted && cfg.ConnectPerMin > 0 && !h.mqttLimits.allow(svc.ID, cfg.ConnectPerMin, ratelimit.ClientKey(m.ip)) {
		refuse(429, "mqtt_refused:connect_rate", mqtt.V3Unavailable, mqtt.V5ConnRate)
		return
	}
	ka := m.connect.KeepAlive
	if (cfg.KeepAliveMin > 0 && (ka == 0 || ka < cfg.KeepAliveMin)) || (cfg.KeepAliveMax > 0 && (ka == 0 || ka > cfg.KeepAliveMax)) {
		refuse(400, "mqtt_refused:keepalive", mqtt.V3NotAuthorized, mqtt.V5NotAuthorized)
		return
	}
	if action := h.mqttIdentity(c, m.host, cfg, m.connect.ClientID); action != "" {
		v3, v5 := byte(mqtt.V3NotAuthorized), byte(mqtt.V5NotAuthorized)
		if action == "mqtt_refused:client_id" {
			v3, v5 = mqtt.V3BadClientID, mqtt.V5BadClientID
		}
		refuse(403, action, v3, v5)
		return
	}

	broker, err := dialBroker(ctx, cfg.Broker)
	if err != nil {
		_, _ = c.Write(mqtt.Refusal(m.connect.Version, mqtt.V3Unavailable, mqtt.V5Unavailable))
		m.log(502, false, "mqtt_broker_error")
		return
	}
	defer broker.Close()
	if _, err := broker.Write(append(hdr.Raw, body...)); err != nil {
		_, _ = c.Write(mqtt.Refusal(m.connect.Version, mqtt.V3Unavailable, mqtt.V5Unavailable))
		m.log(502, false, "mqtt_broker_error")
		return
	}
	m.log(200, false, "mqtt_connect")
	metrics.MQTTConnects.WithLabelValues(m.app).Inc()
	active := metrics.MQTTConnections.WithLabelValues(m.app)
	active.Inc()
	mqttStat(m.app, func(s *mqttServiceStats) { s.clients++ })
	defer func() {
		active.Dec()
		mqttStat(m.app, func(s *mqttServiceStats) { s.clients-- })
	}()
	_ = c.SetDeadline(time.Time{})

	p := &mqttPipe{m: m, client: c, broker: broker, version: m.connect.Version, maxInflight: cfg.MaxInflight, inflight: map[int]struct{}{},
		policy: newMQTTPolicy(cfg, mqtt.Client{ID: m.connect.ClientID, User: m.connect.Username})}
	// The spec's own idle limit: one and a half keep-alives without a packet.
	if ka > 0 {
		p.idle = time.Duration(ka) * 1500 * time.Millisecond
	}
	done := make(chan struct{})
	go func() {
		p.fromBroker()
		c.Close() // ends fromClient's read
		close(done)
	}()
	p.fromClient(in, maxPacket)
	broker.Close()
	<-done
}

// dialBroker connects to tcp://host:port or tls://host:port through the
// egress guard.
func dialBroker(ctx context.Context, broker string) (net.Conn, error) {
	u, err := url.Parse(broker)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := egress.Dialer(5*time.Second).DialContext(ctx, "tcp", u.Host)
	if err != nil || u.Scheme != "tls" {
		return c, err
	}
	tc := tls.Client(c, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

// mqttPipe copies packets both ways after the CONNECT.
type mqttPipe struct {
	m              *mqttConn
	client, broker net.Conn
	version        byte
	idle           time.Duration
	maxInflight    int
	mu             sync.Mutex
	inflight       map[int]struct{} // packet ids of the client's QoS 1 and 2 PUBLISHes not yet acknowledged
	wmu            sync.Mutex       // one packet at a time to the client
	policy         *mqttPolicy
}

func (p *mqttPipe) fromClient(in *bufio.Reader, maxPacket int) {
	packets, bytes := metrics.MQTTPackets.WithLabelValues(p.m.app, "in"), metrics.MQTTBytes.WithLabelValues(p.m.app, "in")
	for {
		if p.idle > 0 {
			_ = p.client.SetReadDeadline(time.Now().Add(p.idle))
		}
		hdr, body, err := mqtt.ReadPacket(in, maxPacket)
		if err != nil {
			switch {
			case errors.Is(err, mqtt.ErrTooLarge):
				p.m.log(413, true, "mqtt_violation:packet_size")
			case errors.Is(err, mqtt.ErrMalformed):
				p.m.log(400, true, "mqtt_malformed:"+mqtt.TypeName(hdr.Type))
			}
			return // closed, idle past the keep-alive, or cut mid-packet
		}
		pub, err := mqtt.Check(hdr, body, p.version)
		if err != nil {
			p.m.log(400, true, "mqtt_malformed:"+mqtt.TypeName(hdr.Type))
			return
		}
		if !p.permit(hdr, body, pub) {
			continue // answered here, never reaches the broker
		}
		if hdr.Type == mqtt.PUBLISH && pub.QoS > 0 && p.maxInflight > 0 {
			p.mu.Lock()
			p.inflight[pub.PacketID] = struct{}{}
			over := len(p.inflight) > p.maxInflight
			p.mu.Unlock()
			if over {
				p.m.log(429, true, "mqtt_violation:inflight")
				return
			}
		}
		if hdr.Type == mqtt.DISCONNECT {
			_, _ = p.broker.Write(append(hdr.Raw, body...))
			return
		}
		if _, err := p.broker.Write(append(hdr.Raw, body...)); err != nil {
			return
		}
		packets.Inc()
		bytes.Add(float64(len(hdr.Raw) + len(body)))
		if hdr.Type == mqtt.PUBLISH {
			mqttPublished(p.m.app, true)
		}
	}
}

// relay copies one broker packet to the client whole, holding wmu so an
// answer of Palisade's own never lands inside it.
func (p *mqttPipe) relay(in *bufio.Reader, hdr mqtt.Header) bool {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if _, err := p.client.Write(hdr.Raw); err != nil {
		return false
	}
	if ack := hdr.Type == mqtt.PUBACK || hdr.Type == mqtt.PUBREC || hdr.Type == mqtt.PUBCOMP; ack && hdr.Remaining <= 64<<10 {
		body := make([]byte, hdr.Remaining)
		if _, err := io.ReadFull(in, body); err != nil {
			return false
		}
		// A PUBREC ends the flow only when it refuses (MQTT 5 reason
		// code 0x80 or above); otherwise PUBCOMP follows.
		if hdr.Type != mqtt.PUBREC || (len(body) > 2 && body[2] >= 0x80) {
			p.mu.Lock()
			delete(p.inflight, mqtt.AckID(body))
			p.mu.Unlock()
		}
		_, err := p.client.Write(body)
		return err == nil
	}
	_, err := io.CopyN(p.client, in, int64(hdr.Remaining))
	return err == nil
}

// fromBroker streams the broker's packets to the client, reading only the
// fixed header, and the body of the acknowledgements inflight needs.
func (p *mqttPipe) fromBroker() {
	in := bufio.NewReader(p.broker)
	packets, bytes := metrics.MQTTPackets.WithLabelValues(p.m.app, "out"), metrics.MQTTBytes.WithLabelValues(p.m.app, "out")
	for {
		hdr, err := mqtt.ReadHeader(in, mqtt.MaxRemaining)
		if err != nil {
			if errors.Is(err, mqtt.ErrMalformed) {
				p.m.log(502, false, "mqtt_broker_malformed")
			}
			return
		}
		if !mqtt.FromServer(hdr.Type, p.version) {
			p.m.log(502, false, "mqtt_broker_malformed")
			return
		}
		if !p.relay(in, hdr) {
			return
		}
		packets.Inc()
		bytes.Add(float64(len(hdr.Raw) + hdr.Remaining))
		if hdr.Type == mqtt.PUBLISH {
			mqttPublished(p.m.app, false)
		}
	}
}

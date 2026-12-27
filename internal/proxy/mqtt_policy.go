package proxy

import (
	"crypto/tls"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"palisade/internal/notify/metrics"
	"palisade/internal/security/mqtt"
	"palisade/internal/storage"
)

// MQTT identity and topic rules (issue #407).

// mqttIdentity checks a CONNECT's client id against the service's client
// cert binding and patterns; it returns the refusal's action, "" to pass.
func (h *Handler) mqttIdentity(c net.Conn, host string, cfg storage.MQTT, clientID string) string {
	if cfg.Identity == "cert" {
		tc, ok := c.(*tls.Conn)
		if !ok {
			return "mqtt_refused:identity"
		}
		st := tc.ConnectionState()
		cc, ok := h.registry.CheckConnCert(host, &st)
		if !ok || !cc.Verified {
			return "mqtt_refused:identity"
		}
		if !slices.Contains(cc.Names, clientID) {
			return "mqtt_refused:client_id"
		}
	}
	if pats := strings.Fields(cfg.ClientIDs); len(pats) > 0 && !slices.ContainsFunc(pats, func(p string) bool { return mqtt.Glob(p, clientID) }) {
		return "mqtt_refused:client_id"
	}
	return ""
}

// maxAliases caps the MQTT 5 topic aliases remembered per connection.
const maxAliases = 1024

// mqttPolicy is one connection's topic rules and the state they need.
type mqttPolicy struct {
	client    mqtt.Client
	aclOn     bool
	rules     []mqtt.Rule
	retain    []string
	maxQoS    byte
	maxLevels int
	maxSubs   int
	subs      map[string]struct{} // filters subscribed to
	aliases   map[int]string      // MQTT 5 topic alias -> topic
	dropped   map[int]struct{}    // QoS 2 ids refused with a plain PUBREC (3.1.1), until their PUBREL
	logged    map[string]bool     // reasons already logged on this connection
	msgs      *rate.Limiter       // PUBLISHes per second, nil = no limit (issue #408)
	bytes     *rate.Limiter       // payload bytes per second
	payload   []mqtt.Payload
	schemaLog bool // a schema failure is logged, not refused
}

// payloadRules caches compiled payload rules by their stored text, so a
// fleet reconnecting doesn't compile the same schemas once per device.
var payloadRules struct {
	sync.Mutex
	m map[string][]mqtt.Payload
}

func compiledPayloadRules(text string) []mqtt.Payload {
	payloadRules.Lock()
	defer payloadRules.Unlock()
	if r, ok := payloadRules.m[text]; ok {
		return r
	}
	r, err := mqtt.CompilePayloadRules(text)
	if err != nil { // the UI checks them on save
		log.Printf("mqtt payload rules: %v", err)
	}
	if payloadRules.m == nil || len(payloadRules.m) >= 64 { // old texts after edits
		payloadRules.m = map[string][]mqtt.Payload{}
	}
	payloadRules.m[text] = r
	return r
}

func newMQTTPolicy(cfg storage.MQTT, c mqtt.Client) *mqttPolicy {
	p := &mqttPolicy{client: c, aclOn: cfg.ACLOn, maxQoS: byte(min(max(cfg.MaxQoS, 0), 2)), maxLevels: cfg.MaxLevels, maxSubs: cfg.MaxSubs,
		subs: map[string]struct{}{}, aliases: map[int]string{}, dropped: map[int]struct{}{}, logged: map[string]bool{}}
	if cfg.ACLOn {
		rules, err := mqtt.ParseACL(cfg.ACL)
		if err != nil { // the UI checks it on save; a bad stored row denies everything
			log.Printf("mqtt acl: %v", err)
		}
		p.rules = rules
		p.retain = strings.Fields(cfg.RetainTopics)
	}
	// One second of burst. The broker allows one connection per client id,
	// so a bucket per connection is a bucket per client id.
	if cfg.PubPerSec > 0 {
		p.msgs = rate.NewLimiter(rate.Limit(cfg.PubPerSec), cfg.PubPerSec)
	}
	if cfg.PubKiBPerSec > 0 {
		p.bytes = rate.NewLimiter(rate.Limit(cfg.PubKiBPerSec<<10), max(cfg.PubKiBPerSec<<10, cfg.MaxPacketKiB<<10, mqttDefaultMaxPacket))
	}
	if cfg.SchemaMode != "" && cfg.SchemaMode != "off" {
		p.payload = compiledPayloadRules(cfg.PayloadRules)
		p.schemaLog = cfg.SchemaMode == "log"
	}
	return p
}

// publish returns why a PUBLISH to topic is refused, "" if it isn't, or
// "schema:log" when it passes with a payload its schema refuses.
func (pol *mqttPolicy) publish(topic string, info mqtt.Info) string {
	switch {
	case topic == "":
		return "alias"
	case info.QoS > pol.maxQoS:
		return "qos"
	case pol.maxLevels > 0 && mqtt.Levels(topic) > pol.maxLevels:
		return "levels"
	case pol.aclOn && info.Retain && !mqtt.MatchAny(pol.retain, pol.client, topic):
		return "retain"
	case pol.aclOn && !mqtt.AllowPublish(pol.rules, pol.client, topic):
		return "pub"
	}
	note := ""
	if r := mqtt.CheckPayload(pol.payload, pol.client, topic, info.Payload); r == "schema" && pol.schemaLog {
		note = "schema:log" // passes, logged
	} else if r != "" {
		return r
	}
	now := time.Now()
	if pol.msgs != nil && !pol.msgs.AllowN(now, 1) {
		return "rate"
	}
	if pol.bytes != nil && !pol.bytes.AllowN(now, len(info.Payload)) {
		return "bytes"
	}
	return note
}

// v5Code is the MQTT 5 reason code a refused PUBLISH is answered with.
func v5Code(reason string) byte {
	switch reason {
	case "rate", "bytes":
		return mqtt.V5QuotaExceeded
	case "size", "schema":
		return mqtt.V5PayloadInvalid
	}
	return mqtt.V5NotAuthorized
}

// subscribe returns why a SUBSCRIBE is refused and the filter, or lowers
// each requested QoS to the maximum in body and records the filters.
func (pol *mqttPolicy) subscribe(filters []mqtt.Filter, body []byte) (reason, filter string) {
	added := 0
	for _, f := range filters {
		t := mqtt.Unshare(f.Topic)
		if pol.maxLevels > 0 && mqtt.Levels(t) > pol.maxLevels {
			return "levels", f.Topic
		}
		if pol.aclOn && !mqtt.AllowSubscribe(pol.rules, pol.client, t) {
			return "sub", f.Topic
		}
		if _, ok := pol.subs[f.Topic]; !ok {
			added++
		}
	}
	if pol.maxSubs > 0 && len(pol.subs)+added > pol.maxSubs {
		return "subs", filters[0].Topic
	}
	for _, f := range filters {
		if body[f.Opt]&3 > pol.maxQoS {
			body[f.Opt] = body[f.Opt]&^3 | pol.maxQoS
		}
		pol.subs[f.Topic] = struct{}{}
	}
	return "", ""
}

// permit applies the policy to a checked client packet. A refused one is
// answered here as the broker would and false returned; body may be
// rewritten (a SUBSCRIBE's QoS).
func (p *mqttPipe) permit(hdr mqtt.Header, body []byte, info mqtt.Info) bool {
	pol := p.policy
	id := []byte{byte(info.PacketID >> 8), byte(info.PacketID)} //nolint:gosec // G115: a packet id is a u16
	switch hdr.Type {
	case mqtt.PUBLISH:
		topic := info.Topic
		if info.Alias > 0 {
			if topic != "" {
				if _, known := pol.aliases[info.Alias]; known || len(pol.aliases) < maxAliases {
					pol.aliases[info.Alias] = topic
				}
			} else {
				topic = pol.aliases[info.Alias]
			}
		}
		reason := pol.publish(topic, info)
		if reason == "" || reason == "schema:log" {
			if reason != "" {
				p.logOnce(reason, topic, false)
			}
			return true
		}
		p.refused(reason, topic)
		switch {
		case info.QoS == 0: // dropped: QoS 0 has no answer
		case p.version == 5: // a reason code ends the flow, PUBACK or PUBREC alike
			p.answer(mqtt.Encode(byte(mqtt.PUBACK+info.QoS-1)<<4, append(id, v5Code(reason))))
		case info.QoS == 1: // 3.1.1 has no refusal: acknowledge and drop
			p.answer(mqtt.Encode(mqtt.PUBACK<<4, id))
		default:
			pol.dropped[info.PacketID] = struct{}{}
			p.answer(mqtt.Encode(mqtt.PUBREC<<4, id))
		}
		return false
	case mqtt.PUBREL:
		if _, ok := pol.dropped[info.PacketID]; ok {
			delete(pol.dropped, info.PacketID)
			p.answer(mqtt.Encode(mqtt.PUBCOMP<<4, id))
			return false
		}
	case mqtt.SUBSCRIBE:
		reason, filter := pol.subscribe(info.Filters, body)
		if reason == "" {
			return true
		}
		p.refused(reason, filter)
		ack, code := id, byte(0x80)
		if p.version == 5 {
			ack, code = append(ack, 0), mqtt.V5NotAuthorized // no properties
		}
		for range info.Filters {
			ack = append(ack, code)
		}
		p.answer(mqtt.Encode(mqtt.SUBACK<<4, ack))
		return false
	case mqtt.UNSUBSCRIBE:
		for _, f := range info.Filters {
			delete(pol.subs, f.Topic)
		}
	}
	return true
}

// refused logs the first refusal of each reason on a connection and counts
// every one: a misconfigured device publishing every second would
// otherwise fill the log.
func (p *mqttPipe) refused(reason, topic string) { p.logOnce(reason, topic, true) }

func (p *mqttPipe) logOnce(reason, topic string, blocked bool) {
	action := "mqtt_acl:" + reason
	if p.policy.logged[reason] {
		metrics.MQTTRefused.WithLabelValues(p.m.app, action).Inc()
		return
	}
	p.policy.logged[reason] = true
	status := 200
	if blocked {
		status = 403
		if reason == "rate" || reason == "bytes" {
			status = 429
		}
	}
	p.m.logTopic(status, blocked, action, topic)
}

// answer writes a packet of Palisade's own to the client.
func (p *mqttPipe) answer(b []byte) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_, _ = p.client.Write(b)
}

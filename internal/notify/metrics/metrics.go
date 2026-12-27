// Package metrics exposes Prometheus-format counters, a latency histogram,
// and gauges for internal queue/service health. Scraped via
// {admin.path}/metrics, behind the same Basic Auth as the rest of the admin
// UI — Prometheus scrape configs support basic_auth natively, so this needs
// no separate auth model.
package metrics

import (
	"net/http"
	"time"

	"palisade/internal/security/waf"
	"palisade/internal/storage"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	RequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_http_requests_total",
		Help: "Total requests handled, labeled by app and final HTTP status code.",
	}, []string{"app", "status"})

	RequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "palisade_http_request_duration_seconds",
		Help:    "Request handling latency in seconds, including WAF inspection and proxying.",
		Buckets: prometheus.DefBuckets,
	}, []string{"app"})

	IPBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_ip_blocked_total",
		Help: "Requests denied by the IP blocklist, labeled by app.",
	}, []string{"app"})

	GeoBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_geo_blocked_total",
		Help: "Requests denied by country/geo rules, labeled by app and country code.",
	}, []string{"app", "country"})

	WAFBlockedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_waf_blocked_total",
		Help: "Requests denied by the Coraza WAF, labeled by app and the matched rule's action.",
	}, []string{"app", "action"})

	RateLimitedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_rate_limited_total",
		Help: "Requests denied by the per-IP rate limiter, labeled by app.",
	}, []string{"app"})

	CacheResultsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_cache_results_total",
		Help: "Proxied requests to Varnish-cached services, labeled by app and cache result (hit, miss, pass).",
	}, []string{"app", "result"})

	BotChallengedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_bot_challenged_total",
		Help: "Requests redirected to the JS PoW challenge because their bot anomaly score exceeded the threshold.",
	}, []string{"app"})

	// StageDuration breaks RequestDuration's total down by which pipeline
	// stage the time was actually spent in — "enrich" (ASN/bot/TLS/threat-
	// score lookups), "blocklist" (IP+geo checks), "challenge" (bot gate),
	// "ratelimit" (global+per-service), "waf" (Coraza inspection), "proxy"
	// (backend round trip). A request that's
	// blocked or redirected early only contributes to the stages it actually
	// reached, which is the point: RequestDuration alone can't tell you
	// whether a slow reply was spent in the WAF or waiting on the backend,
	// this can. Deliberately not labeled by app too — stage x app would
	// multiply cardinality for a breakdown that's meant to answer "which
	// stage is slow", not "which stage is slow for which app".
	StageDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "palisade_stage_duration_seconds",
		Help:    "Time spent per request-pipeline stage, labeled by stage.",
		Buckets: prometheus.DefBuckets,
	}, []string{"stage"})
)

// currentDB/currentRegistry/currentLimiter back the gauges below. Set once
// from internal/app after each is constructed; read lazily on every scrape rather
// than polled on a timer, matching the rest of this codebase's preference for
// passive/pull-based observation over background polling loops.
var (
	currentDB       *storage.DB
	currentRegistry interface{ List() []storage.Service }
	currentLimiter  interface{ TrackedIPs() int }
)

// SetDB makes the log-write queue depth visible to /metrics.
func SetDB(db *storage.DB) { currentDB = db }

// SetRegistry makes the configured-service count visible to /metrics.
func SetRegistry(r interface{ List() []storage.Service }) { currentRegistry = r }

// SetLimiter makes the per-IP bucket count visible to /metrics.
func SetLimiter(l interface{ TrackedIPs() int }) { currentLimiter = l }

var _ = promauto.NewGaugeFunc(prometheus.GaugeOpts{
	Name: "palisade_log_queue_depth",
	Help: "Current number of request-log entries buffered waiting to be scored or written to the database.",
}, func() float64 {
	if currentDB == nil {
		return 0
	}
	return float64(currentDB.QueueDepth())
})

var _ = promauto.NewCounterFunc(prometheus.CounterOpts{
	Name: "palisade_log_dropped_total",
	Help: "Request-log entries dropped instead of stored (queue full or write failed). Scoring and the access log still saw them unless the first queue was full.",
}, func() float64 {
	if currentDB == nil {
		return 0
	}
	return float64(currentDB.LogDropped())
})

var _ = promauto.NewGaugeFunc(prometheus.GaugeOpts{
	Name: "palisade_waf_inspections_in_flight",
	Help: "Large request bodies being inspected by the WAF right now (capped at the CPU count).",
}, func() float64 { return float64(waf.InspectionsInFlight()) })

var _ = promauto.NewCounterFunc(prometheus.CounterOpts{
	Name: "palisade_waf_inspections_shed_total",
	Help: "Requests answered 503 because every body-inspection slot stayed busy.",
}, func() float64 { return float64(waf.InspectionsShed()) })

var _ = promauto.NewCounterFunc(prometheus.CounterOpts{
	Name: "palisade_waf_body_timeouts_total",
	Help: "Requests answered 408 because the client sent an inspected body too slowly.",
}, func() float64 { return float64(waf.BodyTimeouts()) })

var _ = promauto.NewCounterFunc(prometheus.CounterOpts{
	Name: "palisade_waf_verdict_cache_hits_total",
	Help: "WAF checks answered from the 5s verdict cache instead of running the rules.",
}, func() float64 { return float64(waf.VerdictCacheHits()) })

var _ = promauto.NewCounterFunc(prometheus.CounterOpts{
	Name: "palisade_waf_verdict_cache_misses_total",
	Help: "WAF checks that looked in the verdict cache and ran the rules.",
}, func() float64 { return float64(waf.VerdictCacheMisses()) })

// ClamdErrors counts upload scans that failed and were let through (clamd
// down, timeout, size over its limit, unparsable body; issue #340).
var ClamdErrors = promauto.NewCounter(prometheus.CounterOpts{
	Name: "palisade_clamd_errors_total",
	Help: "Upload malware scans that failed open: clamd unreachable, timed out, busy or over its stream limit.",
})

// CrowdSecPushErrors counts autobans that failed to reach a CrowdSec LAPI
// (each failed attempt, and each ban dropped from a full queue; issue #342).
var CrowdSecPushErrors = promauto.NewCounter(prometheus.CounterOpts{
	Name: "palisade_crowdsec_push_errors_total",
	Help: "Failed attempts to push autobans to a CrowdSec LAPI, plus bans dropped from a full push queue.",
})

// ConnsRefused counts connections closed at accept by the per-client cap.
var ConnsRefused = promauto.NewCounter(prometheus.CounterOpts{
	Name: "palisade_conns_refused_total",
	Help: "Connections closed at accept because the client already held --max-conns-per-ip.",
})

var _ = promauto.NewGaugeFunc(prometheus.GaugeOpts{
	Name: "palisade_services_total",
	Help: "Number of backend services currently configured.",
}, func() float64 {
	if currentRegistry == nil {
		return 0
	}
	return float64(len(currentRegistry.List()))
})

var _ = promauto.NewGaugeFunc(prometheus.GaugeOpts{
	Name: "palisade_rate_limit_tracked_ips",
	Help: "Number of per-IP token buckets currently held in memory by the rate limiter.",
}, func() float64 {
	if currentLimiter == nil {
		return 0
	}
	return float64(currentLimiter.TrackedIPs())
})

// backendUp reports each service backend's health on every scrape, read
// from the registry like the gauges above. A backend no request or health
// check has reached yet is left out rather than guessed.
type backendUp struct{ desc *prometheus.Desc }

func (b backendUp) Describe(ch chan<- *prometheus.Desc) { ch <- b.desc }

func (b backendUp) Collect(ch chan<- prometheus.Metric) {
	src, ok := currentRegistry.(interface {
		EachBackend(func(service, backend string, healthy, known bool))
	})
	if !ok {
		return
	}
	src.EachBackend(func(service, backend string, healthy, known bool) {
		if !known {
			return
		}
		v := 0.0
		if healthy {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(b.desc, prometheus.GaugeValue, v, service, backend)
	})
}

func init() {
	prometheus.MustRegister(backendUp{prometheus.NewDesc("palisade_backend_up",
		"1 while a service backend is in rotation, 0 while it is down.", []string{"app", "backend"}, nil)})
}

// RecordRequest updates the request-volume counter and latency histogram.
// Called exactly once per request, regardless of outcome.
func RecordRequest(app, status string, seconds float64) {
	RequestsTotal.WithLabelValues(app, status).Inc()
	RequestDuration.WithLabelValues(app).Observe(seconds)
}

// ObserveStage records how long one pipeline stage took. See StageDuration.
func ObserveStage(stage string, d time.Duration) {
	StageDuration.WithLabelValues(stage).Observe(d.Seconds())
}

// Handler serves the Prometheus text exposition format.
func Handler() http.Handler {
	return promhttp.Handler()
}

// SyslogDropped counts security events that never reached the syslog
// collector: queue full, collector unreachable or a failed write (issue #402).
var SyslogDropped = promauto.NewCounter(prometheus.CounterOpts{
	Name: "palisade_syslog_dropped_total",
	Help: "Syslog messages dropped: send queue full, collector unreachable or write failed.",
})

// MQTT proxy (issue #406), labeled by service.
var (
	MQTTConnects = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_mqtt_connects_total",
		Help: "MQTT CONNECTs passed to the broker.",
	}, []string{"app"})
	MQTTConnections = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "palisade_mqtt_connections",
		Help: "Open MQTT connections to the broker.",
	}, []string{"app"})
	MQTTRefused = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_mqtt_refused_total",
		Help: "MQTT connections refused or closed by a check, labeled by the logged action.",
	}, []string{"app", "action"})
	MQTTPackets = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_mqtt_packets_total",
		Help: "MQTT packets passed through, by direction (in = client to broker).",
	}, []string{"app", "direction"})
	MQTTBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "palisade_mqtt_bytes_total",
		Help: "MQTT bytes passed through, by direction (in = client to broker).",
	}, []string{"app", "direction"})
)

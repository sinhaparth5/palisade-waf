package proxy

import (
	"sort"
	"sync"
	"time"
)

// Live MQTT figures for the dashboard (issue #408): open connections and
// PUBLISHes per second each way, averaged over the last minute.

// mqttStats is keyed by service name.
var mqttStats struct {
	sync.Mutex
	m map[string]*mqttServiceStats
}

type mqttServiceStats struct {
	clients int
	in, out mqttWindow
}

// mqttWindow counts events per second over the last minute.
type mqttWindow struct {
	sec [60]int64
	n   [60]int
}

func (w *mqttWindow) add(now int64) {
	i := now % 60
	if w.sec[i] != now {
		w.sec[i], w.n[i] = now, 0
	}
	w.n[i]++
}

// perSec averages the 60 whole seconds before now.
func (w *mqttWindow) perSec(now int64) float64 {
	sum := 0
	for i, s := range w.sec {
		if s < now && s >= now-60 {
			sum += w.n[i]
		}
	}
	return float64(sum) / 60
}

func mqttStat(app string, f func(*mqttServiceStats)) {
	mqttStats.Lock()
	defer mqttStats.Unlock()
	if mqttStats.m == nil {
		mqttStats.m = map[string]*mqttServiceStats{}
	}
	s := mqttStats.m[app]
	if s == nil {
		s = &mqttServiceStats{}
		mqttStats.m[app] = s
	}
	f(s)
}

// mqttPublished counts one PUBLISH; in is client to broker.
func mqttPublished(app string, in bool) {
	now := time.Now().Unix()
	mqttStat(app, func(s *mqttServiceStats) {
		if in {
			s.in.add(now)
		} else {
			s.out.add(now)
		}
	})
}

// MQTTServiceStats is one service's live MQTT figures.
type MQTTServiceStats struct {
	Service   string  `json:"service"`
	Clients   int     `json:"clients"`
	InPerSec  float64 `json:"in_per_sec"`
	OutPerSec float64 `json:"out_per_sec"`
}

// MQTTStats returns every service with connections or traffic in the last
// minute, by name.
func MQTTStats() []MQTTServiceStats {
	now := time.Now().Unix()
	mqttStats.Lock()
	defer mqttStats.Unlock()
	out := []MQTTServiceStats{}
	for app, s := range mqttStats.m {
		st := MQTTServiceStats{Service: app, Clients: s.clients, InPerSec: s.in.perSec(now), OutPerSec: s.out.perSec(now)}
		if st.Clients > 0 || st.InPerSec > 0 || st.OutPerSec > 0 {
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Service < out[j].Service })
	return out
}

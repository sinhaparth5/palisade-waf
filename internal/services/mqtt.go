package services

import (
	"strings"

	"palisade/internal/storage"
)

// MQTTService picks the service an MQTT connection goes to (issue #406): by
// TLS SNI over a service's hosts, else the one marked default. Only services
// with a broker qualify.
func (r *Registry) MQTTService(sni string) (storage.Service, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if sni != "" {
		if i, ok := r.hosts[strings.ToLower(sni)]; ok && r.list[i].MQTT.Broker != "" {
			return r.list[i], true
		}
		return storage.Service{}, false
	}
	for _, s := range r.list {
		if s.MQTT.Broker != "" && s.MQTT.Default {
			return s, true
		}
	}
	return storage.Service{}, false
}

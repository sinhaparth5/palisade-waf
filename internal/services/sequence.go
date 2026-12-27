package services

import (
	"log"

	"palisade/internal/security/sequence"
	"palisade/internal/storage"
)

// buildSequences parses the request-order rules of every service that has
// them on (issue #404). A stored row that no longer parses is skipped.
func buildSequences(list []storage.Service) map[string][]sequence.Rule {
	out := map[string][]sequence.Rule{}
	for _, s := range list {
		if s.Sequence.Mode == "" {
			continue
		}
		rules, err := sequence.Parse(s.Sequence.Rules)
		if err != nil {
			log.Printf("sequence rules for service %q: %v", s.Name, err)
			continue
		}
		if len(rules) > 0 {
			out[s.Name] = rules
		}
	}
	return out
}

// Sequence returns the service's request-order rules, nil when it has none.
func (r *Registry) Sequence(name string) []sequence.Rule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.sequences[name]
}

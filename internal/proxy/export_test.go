package proxy

import (
	"time"

	"palisade/internal/security/sequence"
)

// ForgetSequenceStart starts the sequence tracker at the zero time, so tests
// don't fall in the fail-open window after startup.
func (h *Handler) ForgetSequenceStart() { h.sequence = sequence.New(time.Time{}) }

// MQTTConnectTimeout is how long a client has to send its CONNECT.
var MQTTConnectTimeout = &mqttConnectTimeout

package waf

import "net/http"

// CheckMessage runs one WebSocket text message through the rules as the
// value of ARGS_POST:message, with the upgrade request's URI and headers
// (issue #403). It returns the blocking rule id, or 0.
//
// ponytail: no inspectSlots or verdict cache; messages are at most 1 MiB and
// the connection's per-second limit bounds the rate. Add slots if CPU shows.
func (e *Engine) CheckMessage(r *http.Request, clientIP string, msg []byte) int {
	if !e.enabled {
		return 0
	}
	tx := e.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	tx.ProcessConnection(clientIP, 0, "", 0)
	tx.ProcessURI(r.RequestURI, r.Method, r.Proto)
	for name, vals := range r.Header {
		for _, v := range vals {
			tx.AddRequestHeader(name, v)
		}
	}
	tx.AddRequestHeader("Host", r.Host)
	if it := tx.ProcessRequestHeaders(); it != nil {
		return it.RuleID
	}
	tx.AddPostRequestArgument("message", string(msg))
	if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
		return it.RuleID
	}
	return 0
}

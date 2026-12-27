package syslog

import (
	"strconv"
	"strings"

	"palisade/internal/storage"
)

// ocsfVersion is the OCSF schema version the HTTP Activity mapping targets.
const ocsfVersion = "1.3.0"

// methodIDs are HTTP Activity (class 4002) activity_id values; any other
// method is 99 (Other).
var methodIDs = map[string]int{
	"CONNECT": 1, "DELETE": 2, "GET": 3, "HEAD": 4, "OPTIONS": 5,
	"POST": 6, "PUT": 7, "TRACE": 8, "PATCH": 9,
}

// OCSF maps entry to an OCSF HTTP Activity event, with the security control
// profile's action and disposition and the rule in firewall_rule. Only the
// fields the generic webhook sends are used.
func OCSF(e storage.RequestLog) map[string]any {
	activity, ok := methodIDs[strings.ToUpper(e.Method)]
	if !ok {
		activity = 99
	}
	severity, action, disposition := 1, 1, 1 // Informational, Allowed, Allowed
	switch {
	case e.Blocked:
		severity, action, disposition = 3, 2, 2 // Medium, Denied, Blocked
	case e.Action != "":
		severity = 2 // Low
	}
	src := map[string]any{"ip": e.RealIP}
	if e.Country != "" {
		src["location"] = map[string]any{"country": e.Country}
	}
	if e.ASN != 0 {
		src["autonomous_system"] = map[string]any{"number": e.ASN, "name": e.Org}
	}
	ev := map[string]any{
		"class_uid":      4002,
		"category_uid":   4,
		"activity_id":    activity,
		"type_uid":       4002*100 + activity,
		"severity_id":    severity,
		"action_id":      action,
		"disposition_id": disposition,
		"time":           e.Timestamp.UnixMilli(),
		"duration":       e.Duration,
		"metadata": map[string]any{
			"version": ocsfVersion,
			"uid":     e.RequestID,
			"product": map[string]any{"name": "Palisade", "vendor_name": "Palisade"},
		},
		"src_endpoint": src,
		"http_request": map[string]any{
			"http_method": e.Method,
			"user_agent":  e.UserAgent,
			"version":     e.Proto,
			"url":         map[string]any{"hostname": e.Host, "path": e.Path, "query_string": e.Query},
		},
		"http_response": map[string]any{"code": e.Status},
		"unmapped": map[string]any{
			"service": e.AppName, "action": e.Action, "ja4": e.JA4, "h2_fp": e.H2, "bot_score": e.BotScore,
		},
	}
	if e.RuleID != 0 {
		ev["firewall_rule"] = map[string]any{"uid": strconv.Itoa(e.RuleID), "name": e.Action}
	}
	if e.TLSVersion != "" {
		ev["tls"] = map[string]any{"version": e.TLSVersion, "cipher": e.TLSCipher, "sni": e.TLSSNI}
	}
	return ev
}

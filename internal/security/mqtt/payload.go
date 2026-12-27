package mqtt

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kaptinlin/jsonschema"
)

// Payload rules (issue #408): per topic filter, a maximum payload size and
// an optional JSON Schema. The first rule whose filter matches a topic
// applies; a topic no rule matches is not checked.

// MaxPayloadRules caps one service's rules.
const MaxPayloadRules = 50

// PayloadRule is one rule as stored (a JSON array of them).
type PayloadRule struct {
	Filter string `json:"filter"`
	MaxKiB int    `json:"max_kib"` // 0 = no limit beyond the max packet size
	Schema string `json:"schema"`  // "" = any payload
}

// Payload is a compiled rule.
type Payload struct {
	Filter   string
	MaxBytes int
	schema   *jsonschema.Schema
}

// ParsePayloadRules reads and checks stored rules; "" is none.
func ParsePayloadRules(text string) ([]PayloadRule, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	var rules []PayloadRule
	if err := json.Unmarshal([]byte(text), &rules); err != nil {
		return nil, fmt.Errorf("payload rules: %w", err)
	}
	if len(rules) > MaxPayloadRules {
		return nil, fmt.Errorf("at most %d payload rules", MaxPayloadRules)
	}
	for i, r := range rules {
		if f, _ := expand(r.Filter, Client{ID: "x", User: "x"}); !ValidFilter(f) {
			return nil, fmt.Errorf("rule %d: %q is not a topic filter", i+1, r.Filter)
		}
		if r.MaxKiB < 0 || r.MaxKiB > 256<<10 {
			return nil, fmt.Errorf("rule %d: max size must be 0 to %d KiB", i+1, 256<<10)
		}
	}
	return rules, nil
}

// CompilePayloadRules parses and compiles stored rules.
func CompilePayloadRules(text string) ([]Payload, error) {
	rules, err := ParsePayloadRules(text)
	if err != nil {
		return nil, err
	}
	out := make([]Payload, 0, len(rules))
	for i, r := range rules {
		p := Payload{Filter: r.Filter, MaxBytes: r.MaxKiB << 10}
		if strings.TrimSpace(r.Schema) != "" {
			if p.schema, err = jsonschema.NewCompiler().Compile([]byte(r.Schema)); err != nil {
				return nil, fmt.Errorf("rule %d: schema: %w", i+1, err)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// CheckPayload returns "size" or "schema" when payload breaks the first
// rule matching topic, "" when it passes.
func CheckPayload(rules []Payload, c Client, topic string, payload []byte) string {
	for _, r := range rules {
		if !MatchAny([]string{r.Filter}, c, topic) {
			continue
		}
		switch {
		case r.MaxBytes > 0 && len(payload) > r.MaxBytes:
			return "size"
		case r.schema != nil && !r.schema.ValidateJSON(payload).IsValid():
			return "schema"
		}
		return ""
	}
	return ""
}

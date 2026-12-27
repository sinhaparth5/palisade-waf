package mqtt

import "testing"

func TestPayloadRules(t *testing.T) {
	for _, bad := range []string{
		`{`,
		`[{"filter":"a/#/b"}]`,
		`[{"filter":"a","max_kib":-1}]`,
		`[{"filter":"a","schema":"{\"type\":7}"}]`,
	} {
		if _, err := CompilePayloadRules(bad); err == nil {
			t.Errorf("%s compiled", bad)
		}
	}
	rules, err := CompilePayloadRules(`[
		{"filter":"devices/%c/temp","max_kib":1,"schema":"{\"type\":\"object\",\"required\":[\"c\"],\"properties\":{\"c\":{\"type\":\"number\"}}}"},
		{"filter":"devices/+/blob","max_kib":1},
		{"filter":"devices/#"}]`)
	if err != nil {
		t.Fatal(err)
	}
	c := Client{ID: "d1"}
	big := make([]byte, 1025)
	for _, tc := range []struct {
		topic, payload, want string
	}{
		{"devices/d1/temp", `{"c": 21.5}`, ""},
		{"devices/d1/temp", `{"c": "hot"}`, "schema"},
		{"devices/d1/temp", `not json`, "schema"},
		{"devices/d1/temp", string(big), "size"},
		{"devices/d2/temp", `anything`, ""}, // %c is d1: falls to devices/#
		{"devices/d2/blob", string(big), "size"},
		{"other", string(big), ""},
	} {
		if got := CheckPayload(rules, c, tc.topic, []byte(tc.payload)); got != tc.want {
			t.Errorf("%s %.20q = %q, want %q", tc.topic, tc.payload, got, tc.want)
		}
	}
	if r, err := CompilePayloadRules(" "); err != nil || r == nil && CheckPayload(r, c, "a", nil) != "" {
		t.Fatal("empty rules")
	}
}

func TestCheckPayloadSlice(t *testing.T) {
	body := append(append([]byte{0, 1, 'a', 0, 7}, 0), "hi"...) // topic a, id 7, no properties, payload hi
	info, err := Check(Header{Type: PUBLISH, Flags: 2}, body, 5)
	if err != nil || string(info.Payload) != "hi" {
		t.Fatalf("%+v %v", info, err)
	}
}

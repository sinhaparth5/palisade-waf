package storage

import (
	"testing"
	"time"
)

// TestRequestFingerprints (issue #401): the HTTP/2 fingerprint is stored
// with the request, and the fingerprint filter matches it or the JA4.
func TestRequestFingerprints(t *testing.T) {
	db := openTestDB(t)
	const ja4, h2 = "t13d1516h2_8daaf6152771_02713d6af862", "2:0|00|0|a,m,p,s"
	now := time.Now()
	id, err := db.InsertRequest(RequestLog{Timestamp: now, RealIP: "203.0.113.1", Path: "/a", JA4: ja4, H2: h2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.InsertRequest(RequestLog{Timestamp: now, RealIP: "203.0.113.2", Path: "/b", JA4: "other"}); err != nil {
		t.Fatal(err)
	}
	d, err := db.GetRequestByID(int(id))
	if err != nil || d.H2 != h2 {
		t.Fatalf("detail h2 = %q, %v", d.H2, err)
	}
	for _, tc := range []struct {
		fp   string
		want int
	}{{"", 2}, {h2, 1}, {ja4, 1}, {"other", 1}, {"nope", 0}} {
		if _, n, err := db.ListRequestsFiltered(LogFilter{Fingerprint: tc.fp, Limit: 10}); err != nil || n != tc.want {
			t.Errorf("fp %q: %d rows, %v; want %d", tc.fp, n, err, tc.want)
		}
	}
	var got []string
	if err := db.ExportRequests(LogFilter{Fingerprint: h2}, func(r RequestLog) bool { got = append(got, r.H2); return true }); err != nil || len(got) != 1 || got[0] != h2 {
		t.Errorf("export = %v, %v", got, err)
	}
}

package storage

import (
	"reflect"
	"testing"
	"time"
)

func TestRecordAPIEndpoints(t *testing.T) {
	db := openTestDB(t)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	ep := func(svc int, method, path string, hits int, at time.Time, types ...string) APIEndpoint {
		return APIEndpoint{ServiceID: svc, Method: method, Path: path, Hits: hits, FirstSeen: at, LastSeen: at, ContentTypes: types}
	}
	for _, tc := range []struct {
		name      string
		hits      []APIEndpoint
		wantAdded int
	}{
		{"first sightings", []APIEndpoint{ep(1, "GET", "/a", 2, t0), ep(1, "POST", "/a", 1, t0, "application/json"), ep(2, "GET", "/a", 1, t0)}, 3},
		{"known one counts, new type merged, cap reached", []APIEndpoint{ep(1, "POST", "/a", 3, t1, "application/json", "text/plain"), ep(1, "GET", "/b", 1, t1)}, 0},
		{"other service has room", []APIEndpoint{ep(2, "GET", "/b", 1, t1)}, 1},
	} {
		added, err := db.RecordAPIEndpoints(tc.hits, 2)
		if err != nil || len(added) != tc.wantAdded {
			t.Fatalf("%s: added %v, err %v", tc.name, added, err)
		}
	}
	got, err := db.ListAPIEndpoints(1)
	if err != nil {
		t.Fatal(err)
	}
	want := []APIEndpoint{ep(1, "GET", "/a", 2, t0), ep(1, "POST", "/a", 4, t0, "application/json", "text/plain")}
	want[0].ContentTypes = []string{}
	want[1].LastSeen = t1
	for i := range got {
		got[i].FirstSeen, got[i].LastSeen = got[i].FirstSeen.UTC(), got[i].LastSeen.UTC()
		if got[i].ContentTypes == nil {
			got[i].ContentTypes = []string{}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("service 1 = %+v\nwant %+v", got, want)
	}
	if err := db.ClearAPIEndpoints(1); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.ListAPIEndpoints(1); len(got) != 0 {
		t.Errorf("after clear %v", got)
	}
	if got, _ := db.ListAPIEndpoints(2); len(got) != 2 {
		t.Errorf("clear touched service 2: %v", got)
	}

	if err := db.SetServiceAPILearn(3, true); err != nil {
		t.Fatal(err)
	}
	if err := db.SetServiceAPILearn(3, true); err != nil {
		t.Fatal(err)
	}
	if l, _ := db.ListServiceAPILearn(); !l[3] {
		t.Error("learning not on")
	}
	if err := db.SetServiceAPILearn(3, false); err != nil {
		t.Fatal(err)
	}
	if l, _ := db.ListServiceAPILearn(); l[3] {
		t.Error("learning not off")
	}
}

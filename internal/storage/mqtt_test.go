package storage

import "testing"

func TestServiceMQTT(t *testing.T) {
	db := openTestDB(t)
	a := MQTT{Broker: "tcp://a:1883", Default: true, ConnectPerMin: 60, MaxPacketKiB: 256, MaxInflight: 20}
	if err := db.SetServiceMQTT(1, a); err != nil {
		t.Fatal(err)
	}
	b := MQTT{Broker: "tls://b:8883", Default: true}
	if err := db.SetServiceMQTT(2, b); err != nil {
		t.Fatal(err)
	}
	all, err := db.ListServiceMQTT()
	if err != nil {
		t.Fatal(err)
	}
	a.Default = false // the default moved to service 2
	if all[1] != a || all[2] != b {
		t.Errorf("stored %+v", all)
	}
	if err := db.SetServiceMQTT(2, MQTT{}); err != nil {
		t.Fatal(err)
	}
	if all, _ := db.ListServiceMQTT(); len(all) != 1 {
		t.Errorf("after turning off: %+v", all)
	}
}

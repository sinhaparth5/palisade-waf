package storage

import "context"

// MQTT is a service's MQTT proxy (issue #406): Broker "" is off, else
// tcp://host:port or tls://host:port. Default takes plain MQTT and MQTTS
// without SNI; at most one service has it.
type MQTT struct {
	Broker        string
	Default       bool
	ConnectPerMin int
	MaxPacketKiB  int
	KeepAliveMin  int
	KeepAliveMax  int
	MaxInflight   int
}

// SetServiceMQTT stores a service's settings; Broker "" removes them.
// Default moves the default to this service.
func (db *DB) SetServiceMQTT(id int, m MQTT) error {
	if m.Broker == "" {
		_, err := db.exec(`DELETE FROM service_mqtt WHERE service_id = ?`, id)
		return err
	}
	tx, err := db.conn.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if m.Default {
		if _, err := tx.ExecContext(context.Background(), `UPDATE service_mqtt SET is_default = 0 WHERE service_id <> ?`, id); err != nil {
			return err
		}
	}
	cols := []string{"broker", "is_default", "connect_per_min", "max_packet_kib", "keepalive_min", "keepalive_max", "max_inflight"}
	if _, err := tx.ExecContext(context.Background(), upsertUpdate("service_mqtt", append([]string{"service_id"}, cols...), "?, ?, ?, ?, ?, ?, ?, ?", []string{"service_id"}, cols),
		id, m.Broker, m.Default, m.ConnectPerMin, m.MaxPacketKiB, m.KeepAliveMin, m.KeepAliveMax, m.MaxInflight); err != nil {
		return err
	}
	return tx.Commit()
}

// ListServiceMQTT returns every stored setting by service id.
func (db *DB) ListServiceMQTT() (map[int]MQTT, error) {
	rows, err := db.query(`SELECT service_id, broker, is_default, connect_per_min, max_packet_kib, keepalive_min, keepalive_max, max_inflight FROM service_mqtt`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]MQTT{}
	for rows.Next() {
		var id int
		var m MQTT
		if err := rows.Scan(&id, &m.Broker, &m.Default, &m.ConnectPerMin, &m.MaxPacketKiB, &m.KeepAliveMin, &m.KeepAliveMax, &m.MaxInflight); err != nil {
			return nil, err
		}
		out[id] = m
	}
	return out, rows.Err()
}

func migrateServiceMQTTTable(source, target *DB) (int, error) {
	all, err := source.ListServiceMQTT()
	if err != nil {
		return 0, err
	}
	n := 0
	for id, m := range all {
		if err := target.SetServiceMQTT(id, m); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

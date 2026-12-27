package storage

// WebSocket is inspection of a service's WebSocket messages after the
// upgrade (issue #403). Mode "" is off, "log" or "enforce"; zero limits are
// off. CRS runs each text message through the service's WAF engine.
type WebSocket struct {
	Mode          string
	MaxMessageKiB int
	PerSecond     int
	CRS           bool
}

// SetServiceWebSocket stores a service's settings; Mode "" removes them.
func (db *DB) SetServiceWebSocket(id int, w WebSocket) error {
	if w.Mode == "" {
		_, err := db.exec(`DELETE FROM service_websocket WHERE service_id = ?`, id)
		return err
	}
	cols := []string{"mode", "max_message_kib", "per_second", "crs"}
	_, err := db.exec(upsertUpdate("service_websocket", append([]string{"service_id"}, cols...), "?, ?, ?, ?, ?", []string{"service_id"}, cols),
		id, w.Mode, w.MaxMessageKiB, w.PerSecond, w.CRS)
	return err
}

// ListServiceWebSocket returns every stored setting by service id.
func (db *DB) ListServiceWebSocket() (map[int]WebSocket, error) {
	rows, err := db.query(`SELECT service_id, mode, max_message_kib, per_second, crs FROM service_websocket`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]WebSocket{}
	for rows.Next() {
		var id int
		var w WebSocket
		if err := rows.Scan(&id, &w.Mode, &w.MaxMessageKiB, &w.PerSecond, &w.CRS); err != nil {
			return nil, err
		}
		out[id] = w
	}
	return out, rows.Err()
}

func migrateServiceWebSocketTable(source, target *DB) (int, error) {
	all, err := source.ListServiceWebSocket()
	if err != nil {
		return 0, err
	}
	n := 0
	for id, w := range all {
		if err := target.SetServiceWebSocket(id, w); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

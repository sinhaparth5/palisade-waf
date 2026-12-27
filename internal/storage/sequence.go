package storage

// Sequence is a service's request-order rules (issue #404). Mode "" is off,
// "log" or "enforce"; Rules is one "METHOD /path requires METHOD /path
// within 10m" per line, see sequence.Parse.
type Sequence struct {
	Mode  string
	Rules string
}

// SetServiceSequence stores a service's rules; Mode "" removes them.
func (db *DB) SetServiceSequence(id int, s Sequence) error {
	if s.Mode == "" {
		_, err := db.exec(`DELETE FROM service_sequence WHERE service_id = ?`, id)
		return err
	}
	cols := []string{"mode", "rules"}
	_, err := db.exec(upsertUpdate("service_sequence", append([]string{"service_id"}, cols...), "?, ?, ?", []string{"service_id"}, cols), id, s.Mode, s.Rules)
	return err
}

// ListServiceSequence returns every stored setting by service id.
func (db *DB) ListServiceSequence() (map[int]Sequence, error) {
	rows, err := db.query(`SELECT service_id, mode, rules FROM service_sequence`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]Sequence{}
	for rows.Next() {
		var id int
		var s Sequence
		if err := rows.Scan(&id, &s.Mode, &s.Rules); err != nil {
			return nil, err
		}
		out[id] = s
	}
	return out, rows.Err()
}

func migrateServiceSequenceTable(source, target *DB) (int, error) {
	all, err := source.ListServiceSequence()
	if err != nil {
		return 0, err
	}
	n := 0
	for id, s := range all {
		if err := target.SetServiceSequence(id, s); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

package storage

import (
	"strconv"
	"strings"
)

// Stuffing is failed-login tracking on a service's login paths (issue #400).
// Mode "" is off, "log" or "enforce". A login fails when the backend answers
// with one of FailStatus, or redirects to a Location containing FailLocation.
type Stuffing struct {
	Mode         string
	UserFields   []string // form/JSON field names; empty = the defaults
	FailStatus   []int
	FailLocation string
	UserLimit    int // failures per username in the window; 0 = off
	ServiceLimit int // failures across the service in the window; 0 = off
	WindowMins   int
}

// SetServiceStuffing stores a service's settings; Mode "" removes them.
func (db *DB) SetServiceStuffing(id int, s Stuffing) error {
	if s.Mode == "" {
		_, err := db.exec(`DELETE FROM service_stuffing WHERE service_id = ?`, id)
		return err
	}
	status := make([]string, len(s.FailStatus))
	for i, c := range s.FailStatus {
		status[i] = strconv.Itoa(c)
	}
	cols := []string{"mode", "user_fields", "fail_status", "fail_location", "user_limit", "service_limit", "window_mins"}
	_, err := db.exec(upsertUpdate("service_stuffing", append([]string{"service_id"}, cols...), "?, ?, ?, ?, ?, ?, ?, ?", []string{"service_id"}, cols),
		id, s.Mode, strings.Join(s.UserFields, " "), strings.Join(status, " "), s.FailLocation, s.UserLimit, s.ServiceLimit, s.WindowMins)
	return err
}

// ListServiceStuffing returns every stored setting by service id.
func (db *DB) ListServiceStuffing() (map[int]Stuffing, error) {
	rows, err := db.query(`SELECT service_id, mode, user_fields, fail_status, fail_location, user_limit, service_limit, window_mins FROM service_stuffing`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]Stuffing{}
	for rows.Next() {
		var id int
		var s Stuffing
		var fields, status string
		if err := rows.Scan(&id, &s.Mode, &fields, &status, &s.FailLocation, &s.UserLimit, &s.ServiceLimit, &s.WindowMins); err != nil {
			return nil, err
		}
		s.UserFields = strings.Fields(fields)
		for _, c := range strings.Fields(status) {
			if n, err := strconv.Atoi(c); err == nil {
				s.FailStatus = append(s.FailStatus, n)
			}
		}
		out[id] = s
	}
	return out, rows.Err()
}

func migrateServiceStuffingTable(source, target *DB) (int, error) {
	all, err := source.ListServiceStuffing()
	if err != nil {
		return 0, err
	}
	n := 0
	for id, s := range all {
		if err := target.SetServiceStuffing(id, s); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

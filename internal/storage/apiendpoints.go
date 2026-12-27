package storage

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// APIEndpoint is one learned endpoint of a service (issue #398): a method
// and a path template, never the values that filled it.
type APIEndpoint struct {
	ServiceID    int
	AppName      string // the service's name when seen; not stored
	Method       string
	Path         string
	ContentTypes []string // request media types, at most MaxEndpointTypes
	FirstSeen    time.Time
	LastSeen     time.Time
	Hits         int
}

// MaxEndpointTypes caps the request media types kept per endpoint.
const MaxEndpointTypes = 5

// SetServiceAPILearn turns endpoint discovery on or off. Off keeps what was
// learned.
func (db *DB) SetServiceAPILearn(id int, on bool) error {
	if !on {
		_, err := db.exec(`DELETE FROM service_api_learn WHERE service_id = ?`, id)
		return err
	}
	_, err := db.exec(upsertIgnore("service_api_learn", []string{"service_id"}, "?", []string{"service_id"}), id)
	return err
}

// ListServiceAPILearn returns the ids of services learning endpoints.
func (db *DB) ListServiceAPILearn() (map[int]bool, error) {
	rows, err := db.query(`SELECT service_id FROM service_api_learn`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]bool{}
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// RecordAPIEndpoints adds hits to the learned endpoints in one transaction:
// a known one gets its count, last sighting and any new media type; an
// unknown one is added while its service has fewer than limit. It returns
// the ones added.
func (db *DB) RecordAPIEndpoints(hits []APIEndpoint, limit int) (added []APIEndpoint, err error) {
	ctx := context.Background()
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	counts := map[int]int{}
	for _, h := range hits {
		var types string
		err = tx.QueryRowContext(ctx, `SELECT content_types FROM api_endpoints WHERE service_id = ? AND method = ? AND path = ?`, h.ServiceID, h.Method, h.Path).Scan(&types)
		switch {
		case err == nil:
			merged := strings.Fields(types)
			for _, t := range h.ContentTypes {
				if len(merged) < MaxEndpointTypes && !slices.Contains(merged, t) {
					merged = append(merged, t)
				}
			}
			if _, err = tx.ExecContext(ctx, `UPDATE api_endpoints SET hits = hits + ?, last_seen = ?, content_types = ? WHERE service_id = ? AND method = ? AND path = ?`,
				h.Hits, h.LastSeen, strings.Join(merged, " "), h.ServiceID, h.Method, h.Path); err != nil {
				return nil, err
			}
			continue
		case !errors.Is(err, sql.ErrNoRows):
			return nil, err
		}
		n, ok := counts[h.ServiceID]
		if !ok {
			if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_endpoints WHERE service_id = ?`, h.ServiceID).Scan(&n); err != nil {
				return nil, err
			}
		}
		if n >= limit {
			counts[h.ServiceID] = n
			continue
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO api_endpoints (service_id, method, path, content_types, first_seen, last_seen, hits) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			h.ServiceID, h.Method, h.Path, strings.Join(h.ContentTypes, " "), h.FirstSeen, h.LastSeen, h.Hits); err != nil {
			return nil, err
		}
		counts[h.ServiceID] = n + 1
		added = append(added, h)
	}
	err = tx.Commit()
	if err != nil {
		return nil, err
	}
	return added, nil
}

// ListAPIEndpoints returns a service's learned endpoints by path, then method.
func (db *DB) ListAPIEndpoints(id int) ([]APIEndpoint, error) {
	rows, err := db.query(`SELECT method, path, content_types, first_seen, last_seen, hits FROM api_endpoints WHERE service_id = ? ORDER BY path, method`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIEndpoint
	for rows.Next() {
		e := APIEndpoint{ServiceID: id}
		var types string
		if err := rows.Scan(&e.Method, &e.Path, &types, &e.FirstSeen, &e.LastSeen, &e.Hits); err != nil {
			return nil, err
		}
		e.ContentTypes = strings.Fields(types)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ClearAPIEndpoints forgets everything a service learned.
func (db *DB) ClearAPIEndpoints(id int) error {
	_, err := db.exec(`DELETE FROM api_endpoints WHERE service_id = ?`, id)
	return err
}

func migrateServiceAPILearnTable(source, target *DB) (int, error) {
	ids, err := source.ListServiceAPILearn()
	if err != nil {
		return 0, err
	}
	n := 0
	for id := range ids {
		if err := target.SetServiceAPILearn(id, true); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

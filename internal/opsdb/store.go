// Package opsdb stores domain-scoped operational history. Neither LDAP
// credentials nor raw helper parameters belong in these records.
package opsdb

import (
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)

type Store struct {
	db         *sql.DB
	realm, dir string
	Driver     string
}
type Record struct {
	Kind, ID, Revision string
	At                 time.Time
	Data               json.RawMessage
}

var Conflict = errors.New("запись изменилась, обновите страницу")

func Open(ctx context.Context, dir, realm, dsnEnv string) (*Store, error) {
	if !filepath.IsAbs(dir) || realm == "" {
		return nil, errors.New("не задан каталог настроек или домен")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	name, dsn := "sqlite", ""
	if dsnEnv != "" {
		name = "postgres"
		dsn = os.Getenv(dsnEnv)
		if dsn == "" {
			return nil, errors.New("не задана переменная подключения PostgreSQL")
		}
	} else {
		file := filepath.Join(dir, "operations.db")
		f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
		if err = f.Close(); err != nil {
			return nil, err
		}
		if err = os.Chmod(file, 0600); err != nil {
			return nil, err
		}
		dsn = (&url.URL{Scheme: "file", Path: filepath.ToSlash(file), RawQuery: "_pragma=busy_timeout(5000)"}).String()
	}
	db, err := sql.Open(name, dsn)
	if err != nil {
		return nil, errors.New("не удалось открыть базу операций")
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		"CREATE TABLE IF NOT EXISTS sambaadm_ops (realm TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, stamp BIGINT NOT NULL, rev TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY (realm,kind,id))",
		"CREATE INDEX IF NOT EXISTS sambaadm_ops_range ON sambaadm_ops (realm,kind,stamp)",
	} {
		if _, err = db.ExecContext(ctx, q); err != nil {
			db.Close()
			return nil, errors.New("не удалось подготовить базу операций " + name)
		}
	}
	return &Store{db, strings.ToLower(realm), dir, name}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Put uses an empty revision for create-only, * for unconditional upsert,
// or an opaque revision for a compare-and-swap.
func (s *Store) Put(ctx context.Context, kind, id, revision string, at time.Time, value any) (string, error) {
	raw, e := json.Marshal(value)
	if e != nil {
		return "", e
	}
	next := uuid.NewString()
	query := "INSERT INTO sambaadm_ops(realm,kind,id,stamp,rev,payload) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT(realm,kind,id) DO NOTHING"
	args := []any{s.realm, kind, id, at.UnixMilli(), next, string(raw)}
	if revision == "*" {
		query = strings.TrimSuffix(query, "NOTHING") + "UPDATE SET stamp=excluded.stamp, rev=excluded.rev, payload=excluded.payload"
	} else if revision != "" {
		// Keep bind order identical for SQLite and PostgreSQL.
		query = "UPDATE sambaadm_ops SET stamp=$1,rev=$2,payload=$3 WHERE realm=$4 AND kind=$5 AND id=$6 AND rev=$7"
		args = []any{at.UnixMilli(), next, string(raw), s.realm, kind, id, revision}
	}
	result, e := s.db.ExecContext(ctx, query, args...)
	if e != nil {
		return "", e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return "", e
	}
	if n != 1 {
		return "", Conflict
	}
	return next, nil
}

// ClaimJob records the start and consumes a scheduled occurrence with a
// single conditional update. A racing cancellation wins or loses atomically.
func (s *Store) ClaimJob(ctx context.Context, r Record, at time.Time, value any) (string, error) {
	if r.Kind == "" || r.Kind == "job" || r.Revision == "" {
		return "", Conflict
	}
	raw, e := json.Marshal(value)
	if e != nil {
		return "", e
	}
	rev := uuid.NewString()
	res, e := s.db.ExecContext(ctx, "UPDATE sambaadm_ops SET kind='job',stamp=$1,rev=$2,payload=$3 WHERE realm=$4 AND kind=$5 AND id=$6 AND rev=$7", at.UnixMilli(), rev, string(raw), s.realm, r.Kind, r.ID, r.Revision)
	if e != nil {
		return "", e
	}
	n, e := res.RowsAffected()
	if e != nil {
		return "", e
	}
	if n != 1 {
		return "", Conflict
	}
	return rev, nil
}

func (s *Store) Get(ctx context.Context, kind, id string, dst any) (string, error) {
	var raw, rev string
	err := s.db.QueryRowContext(ctx, "SELECT rev,payload FROM sambaadm_ops WHERE realm=$1 AND kind=$2 AND id=$3", s.realm, kind, id).Scan(&rev, &raw)
	if err != nil {
		return "", err
	}
	return rev, json.Unmarshal([]byte(raw), dst)
}

// IDs lists names without reading inventory payloads, which can be up to 1 MiB per device.
func (s *Store) IDs(ctx context.Context, kind string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM sambaadm_ops WHERE realm=$1 AND kind=$2 ORDER BY stamp DESC,id DESC", s.realm, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) List(ctx context.Context, kind string, from, until time.Time, limit int) ([]Record, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,stamp,rev,payload FROM sambaadm_ops WHERE realm=$1 AND kind=$2 AND stamp>=$3 AND stamp<$4 ORDER BY stamp DESC,id DESC LIMIT $5", s.realm, kind, from.UnixMilli(), until.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := []Record{}
	for rows.Next() {
		var r Record
		var stamp int64
		var payload string
		if err := rows.Scan(&r.ID, &stamp, &r.Revision, &payload); err != nil {
			return nil, err
		}
		r.Kind = kind
		r.At = time.UnixMilli(stamp).UTC()
		r.Data = json.RawMessage(payload)
		records = append(records, r)
	}
	return records, rows.Err()
}
func (s *Store) Delete(ctx context.Context, kind, id, rev string) error {
	res, e := s.db.ExecContext(ctx, "DELETE FROM sambaadm_ops WHERE realm=$1 AND kind=$2 AND id=$3 AND rev=$4", s.realm, kind, id, rev)
	if e != nil {
		return e
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return Conflict
	}
	return nil
}

// Archive only removes the exact versions durably written to the archive.
func (s *Store) Archive(ctx context.Context, kind string, before time.Time) (int, error) {
	records, e := s.List(ctx, kind, time.Time{}, before, 500)
	if e != nil || len(records) == 0 {
		return 0, e
	}
	dir := filepath.Join(s.dir, "archive")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return 0, e
	}
	file, e := os.CreateTemp(dir, ".records-*")
	if e != nil {
		return 0, e
	}
	defer os.Remove(file.Name())
	z := gzip.NewWriter(file)
	encoder := json.NewEncoder(z)
	for _, r := range records {
		if e = encoder.Encode(r); e != nil {
			break
		}
	}
	if e = errors.Join(e, z.Close(), file.Sync(), file.Close()); e != nil {
		return 0, e
	}
	path := filepath.Join(dir, s.archiveName(kind, uuid.NewString(), records))
	if e = os.Rename(file.Name(), path); e != nil {
		return 0, e
	}
	for i, r := range records {
		if e = s.Delete(ctx, kind, r.ID, r.Revision); e != nil {
			return i, e
		}
	}
	return len(records), nil
}

// Walk streams one domain's records without materialising a month of samples.
// The callback must not re-enter the store while the cursor is open.
func (s *Store) Walk(ctx context.Context, kind string, from, until time.Time, visit func(time.Time, []byte) error) error {
	return s.WalkIDs(ctx, kind, from, until, func(_ string, at time.Time, raw []byte) error { return visit(at, raw) })
}
func (s *Store) WalkIDs(ctx context.Context, kind string, from, until time.Time, visit func(string, time.Time, []byte) error) error {
	rows, e := s.db.QueryContext(ctx, "SELECT id,stamp,payload FROM sambaadm_ops WHERE realm=$1 AND kind=$2 AND stamp>=$3 AND stamp<$4 ORDER BY stamp DESC,id DESC", s.realm, kind, from.UnixMilli(), until.UnixMilli())
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var at int64
		var data []byte
		var id string
		if e := rows.Scan(&id, &at, &data); e != nil {
			return e
		}
		if e := visit(id, time.UnixMilli(at).UTC(), data); e != nil {
			return e
		}
	}
	return rows.Err()
}

// Index returns only timestamps and CAS revisions, without reading large
// reports or exposing credentials in inventory listings.
func (s *Store) Index(ctx context.Context, kind string) (map[string]IndexEntry, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,stamp,rev FROM sambaadm_ops WHERE realm=$1 AND kind=$2", s.realm, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]IndexEntry{}
	for rows.Next() {
		var id, rev string
		var stamp int64
		if err := rows.Scan(&id, &stamp, &rev); err != nil {
			return nil, err
		}
		result[id] = IndexEntry{time.UnixMilli(stamp).UTC(), rev}
	}
	return result, rows.Err()
}

type IndexEntry struct {
	At       time.Time
	Revision string
}

package opsdb

import (
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestStoreIsolationAndArchive(t *testing.T) {
	for _, driver := range []string{"", "SAMBAADM_TEST_PG_DSN"} {
		t.Run("store"+driver, func(t *testing.T) {
			if driver != "" && os.Getenv(driver) == "" {
				t.Skip("requires disposable PostgreSQL")
			}
			ctx, dir := t.Context(), t.TempDir()
			open := func() *Store {
				db, e := Open(ctx, dir, uuid.NewString(), driver)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { db.Close() })
				return db
			}
			a, b := open(), open()
			at := time.Now().UTC().Add(-time.Hour)
			rev, e := a.Put(ctx, "event", "id", "", at, 42)
			if e != nil {
				t.Fatal(e)
			}
			var n int
			jobRev, e := a.Put(ctx, "departures", "batch", "", at, 42)
			if e != nil {
				t.Fatal(e)
			}
			occurrence := Record{Kind: "departures", ID: "batch", Revision: jobRev}
			if _, e = b.ClaimJob(ctx, occurrence, at, 43); !errors.Is(e, Conflict) {
				t.Fatal(e)
			}
			if _, e = a.ClaimJob(ctx, occurrence, at, 43); e != nil {
				t.Fatal(e)
			}
			if _, e = a.ClaimJob(ctx, occurrence, at, 43); !errors.Is(e, Conflict) {
				t.Fatal(e)
			}
			if _, e = a.Get(ctx, "job", "batch", &n); e != nil || n != 43 {
				t.Fatal(n, e)
			}
			if _, e = a.Get(ctx, "departures", "batch", &n); !errors.Is(e, sql.ErrNoRows) {
				t.Fatal(e)
			}
			if _, e = b.Get(ctx, "event", "id", &n); !errors.Is(e, sql.ErrNoRows) {
				t.Fatal(e)
			}
			if _, e = a.Put(ctx, "event", "id", "", at, 1); !errors.Is(e, Conflict) {
				t.Fatal(e)
			}
			if _, e = a.Put(ctx, "event", "id", rev, at, 43); e != nil {
				t.Fatal(e)
			}
			if e = a.Delete(ctx, "event", "id", rev); !errors.Is(e, Conflict) {
				t.Fatal(e)
			}
			if ids, err := a.IDs(ctx, "event"); err != nil || len(ids) != 1 || ids[0] != "id" {
				t.Fatal(ids, err)
			}
			if ids, err := b.IDs(ctx, "event"); err != nil || len(ids) != 0 {
				t.Fatal(ids, err)
			}
			rows, e := a.List(ctx, "event", at, at.Add(time.Second), 20)
			if e != nil || len(rows) != 1 || string(rows[0].Data) != "43" {
				t.Fatalf("rows %v %v", rows, e)
			}
			if n, e := a.Archive(ctx, "event", at.Add(time.Second)); n != 1 || e != nil {
				t.Fatal(n, e)
			}
			if _, e = a.Get(ctx, "event", "id", &n); !errors.Is(e, sql.ErrNoRows) {
				t.Fatal(e)
			}
			found, partial, e := a.SearchArchive(ctx, "event", at.Truncate(time.Millisecond), at.Add(time.Second), "43")
			if e != nil || partial || len(found) != 1 || found[0].ID != "id" {
				t.Fatal(e, partial, found)
			}
			for _, tc := range []struct {
				s     *Store
				term  string
				until time.Time
			}{{b, "43", at.Add(time.Second)}, {a, "missing", at.Add(time.Second)}, {a, "", at.Truncate(time.Millisecond)}} {
				got, partial, e := tc.s.SearchArchive(ctx, "event", at.Add(-time.Hour), tc.until, tc.term)
				if e != nil || partial || len(got) != 0 {
					t.Fatal(got, partial, e)
				}
			}
			paths, _ := filepath.Glob(filepath.Join(dir, "archive", "*.gz"))
			if len(paths) != 1 {
				t.Fatal(paths)
			}
			f, e := os.Open(paths[0])
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			z, e := gzip.NewReader(f)
			if e != nil {
				t.Fatal(e)
			}
			defer z.Close()
			var row Record
			if e = json.NewDecoder(z).Decode(&row); e != nil || row.ID != "id" || string(row.Data) != "43" {
				t.Fatal(e, row)
			}
		})
	}
}
func TestStoreIsolationAndArchiveDamage(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	db, e := Open(ctx, dir, "example.com", "")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	at := time.Now().UTC().Truncate(time.Millisecond)
	until := at.Add(time.Second)
	if _, e = db.Put(ctx, "event", "id", "", at, "Вход"); e != nil {
		t.Fatal(e)
	}
	if n, e := db.Archive(ctx, "event", until); n != 1 || e != nil {
		t.Fatal(n, e)
	}
	files, e := os.ReadDir(filepath.Join(dir, "archive"))
	if e != nil || len(files) != 1 {
		t.Fatal(files, e)
	}
	path := filepath.Join(dir, "archive", files[0].Name())
	if e = os.WriteFile(filepath.Join(dir, "archive", "event-20261230-anonymous.jsonl.gz"), []byte("legacy"), 0600); e != nil {
		t.Fatal(e)
	}
	rows, partial, e := db.SearchArchive(ctx, "event", at, until, "вХОД")
	if e != nil || partial || len(rows) != 1 {
		t.Fatal(rows, partial, e)
	}
	info, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Truncate(path, info.Size()-1); e != nil {
		t.Fatal(e)
	}
	if rows, _, e := db.SearchArchive(ctx, "event", at, until, ""); e == nil || len(rows) > 0 {
		t.Fatal(rows, e)
	}
}

func BenchmarkHistory10000(b *testing.B) {
	ctx := b.Context()
	db, e := Open(ctx, b.TempDir(), "bench", "")
	if e != nil {
		b.Fatal(e)
	}
	defer db.Close()
	at := time.Now().UTC()
	for i := range 10000 {
		if _, e = db.Put(ctx, "sample", fmt.Sprint(i), "", at.Add(-time.Duration(i)*time.Minute), map[string]any{"Node": "dc.test", "CPU": i % 100}); e != nil {
			b.Fatal(e)
		}
	}
	b.ResetTimer()
	for range b.N {
		rows, e := db.List(ctx, "sample", at.Add(-8*24*time.Hour), at.Add(time.Second), 10000)
		if e != nil || len(rows) != 10000 {
			b.Fatal(e)
		}
	}
}

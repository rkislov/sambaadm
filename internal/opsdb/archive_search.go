package opsdb

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Legacy archives did not record a realm. Never infer one from a shared directory.
func (s *Store) archivePrefix(kind string) string {
	return fmt.Sprintf("%s-%x-", kind, sha256.Sum256([]byte(s.realm)))
}

func (s *Store) archiveName(kind, id string, rows []Record) string {
	return fmt.Sprintf("%s%019d-%019d-%s.jsonl.gz", s.archivePrefix(kind), rows[0].At.UnixMilli(), rows[len(rows)-1].At.UnixMilli(), id)
}

var errArchiveRead = errors.New("не удалось проверить архив операций")

// SearchArchive reads only intersecting batches. Bound both expanded data and the response.
func (s *Store) SearchArchive(ctx context.Context, kind string, from, until time.Time, term string) ([]Record, bool, error) {
	dir := filepath.Join(s.dir, "archive")
	out := []Record{}
	entries, e := os.ReadDir(dir)
	if errors.Is(e, os.ErrNotExist) {
		return out, false, nil
	}
	if e != nil {
		return nil, false, errArchiveRead
	}
	prefix := s.archivePrefix(kind)
	term = strings.ToLower(term)
	remaining := int64(128 << 20)
	response := 8 << 20
	partial := false
	seen := map[string]bool{}
	for _, entry := range slices.Backward(entries) {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		name, ok := strings.CutPrefix(entry.Name(), prefix)
		if !ok || !strings.HasSuffix(name, ".jsonl.gz") {
			continue
		}
		parts := strings.SplitN(name, "-", 3)
		if len(parts) != 3 || !entry.Type().IsRegular() {
			return nil, false, errArchiveRead
		}
		end, err1 := strconv.ParseInt(parts[0], 10, 64)
		start, err2 := strconv.ParseInt(parts[1], 10, 64)
		if err1 != nil || err2 != nil || start > end {
			return nil, false, errArchiveRead
		}
		if time.UnixMilli(start).Compare(until) >= 0 || time.UnixMilli(end).Before(from) {
			continue
		}
		if remaining <= 0 {
			partial = true
			break
		}
		err := readBatch(ctx, filepath.Join(dir, entry.Name()), &remaining, func(row Record) error {
			if row.Kind != kind || row.Revision == "" || row.At.UnixMilli() < start || row.At.UnixMilli() > end {
				return errArchiveRead
			}
			if row.At.Before(from) || !row.At.Before(until) || seen[row.Revision] || term != "" && !strings.Contains(strings.ToLower(string(row.Data)), term) {
				return nil
			}
			if len(out) >= 10000 || len(row.Data) > response {
				partial = true
				return nil
			}
			seen[row.Revision] = true
			response -= len(row.Data)
			out = append(out, row)
			return nil
		})
		if err != nil {
			return nil, false, errArchiveRead
		}
		if partial {
			break
		}
	}
	slices.SortStableFunc(out, func(a, b Record) int { return b.At.Compare(a.At) })
	return out, partial, nil
}

func readBatch(ctx context.Context, path string, remaining *int64, visit func(Record) error) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	z, e := gzip.NewReader(f)
	if e != nil {
		return e
	}
	defer z.Close()
	reader := &io.LimitedReader{R: z, N: *remaining + 1}
	dec := json.NewDecoder(reader)
	for count := 0; ; count++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var row Record
		e = dec.Decode(&row)
		if reader.N <= 0 {
			return errors.New("archive too large")
		}
		if e == io.EOF && count > 0 {
			*remaining = reader.N - 1
			return nil
		}
		if e != nil || count >= 500 {
			return errArchiveRead
		}
		if err := visit(row); err != nil {
			return err
		}
	}
}

// ImportLegacy requires a separately approved binding for old, unlabelled
// batches. The browser cannot supply that binding or choose a destination.
func (s *Store) ImportLegacy(ctx context.Context, kind string, raw []byte, confirm string) (map[string]any, error) {
	if !filepath.IsLocal(kind) || filepath.Base(kind) != kind || kind == "." || strings.ContainsAny(kind, "\\\x00") || len(raw) > 2<<20 || s.realm == "" {
		return nil, errArchiveRead
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	var approved map[string]struct{ BaseDN, Kind string }
	manifest := filepath.Join(s.dir, "legacy-archives.json")
	st, e := os.Lstat(manifest)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() > 1<<20 {
		return nil, errors.New("нет защищённого списка legacy-archives.json")
	}
	data, e := os.ReadFile(manifest)
	if e != nil || json.Unmarshal(data, &approved) != nil || strings.ToLower(approved[hash].BaseDN) != s.realm || approved[hash].Kind != kind {
		return nil, errors.New("не подтверждены домен, раздел или SHA-256 архива")
	}
	dir := filepath.Join(s.dir, "archive")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	f, e := os.CreateTemp(dir, ".legacy-")
	if e != nil {
		return nil, e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(raw)
	if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
		return nil, e
	}
	budget := int64(32 << 20)
	var rows []Record
	seen := map[string]bool{}
	e = readBatch(ctx, f.Name(), &budget, func(r Record) error {
		if r.Kind != kind || r.ID == "" || r.Revision == "" || seen[r.Revision] || r.At.UnixMilli() <= 0 || r.At.After(time.Now().Add(time.Minute)) || !json.Valid(r.Data) {
			return errArchiveRead
		}
		seen[r.Revision] = true
		r.Data = nil
		rows = append(rows, r)
		return nil
	})
	if e != nil || len(rows) == 0 {
		return nil, errArchiveRead
	}
	slices.SortFunc(rows, func(a, b Record) int { return b.At.Compare(a.At) })
	if confirm != "" {
		if confirm != hash {
			return nil, Conflict
		}
		if e = os.Link(f.Name(), filepath.Join(dir, s.archiveName(kind, hash, rows))); e != nil {
			return nil, errors.New("архив уже добавлен или каталог недоступен")
		}
	}
	return map[string]any{"SHA256": hash, "Count": len(rows), "BaseDN": s.realm, "Kind": kind}, nil
}

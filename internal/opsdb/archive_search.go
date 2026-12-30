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

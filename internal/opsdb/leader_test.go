package opsdb

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPostgresFailover(t *testing.T) {
	const env = "SAMBAADM_TEST_PG_DSN"
	if os.Getenv(env) == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	realm := uuid.NewString()
	first, e := WaitLeader(t.Context(), env, realm)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	if other, _ := WaitLeader(ctx, env, realm); other != nil {
		other.Close()
		first.Close()
		t.Fatal("two leaders")
	}
	if _, e = first.conn.ExecContext(t.Context(), "select pg_advisory_unlock_all()"); e != nil {
		first.Close()
		t.Fatal(e)
	}
	watch, stop := context.WithTimeout(t.Context(), 4*time.Second)
	defer stop()
	e = first.Watch(watch)
	first.Close()
	if e == nil || watch.Err() != nil {
		t.Fatalf("lock loss not detected: %v", e)
	}
	second, e := WaitLeader(watch, env, realm)
	if e != nil {
		t.Fatal(e)
	}
	second.Close()
}

package opsdb

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"time"
)

// A standby does not open an HTTP listener or run automation. Keep the
// session-level lock on a dedicated connection, never in the query pool.
type Leader struct {
	db   *sql.DB
	conn *sql.Conn
	pid  int
}

func (l *Leader) Close() { l.conn.Close(); l.db.Close() }
func WaitLeader(ctx context.Context, env, realm string) (*Leader, error) {
	return WaitLeaderObserved(ctx, env, realm, nil)
}

// WaitLeaderObserved calls waiting after releasing each unsuccessful connection.
// A standby never holds the advisory lock during this callback.
func WaitLeaderObserved(ctx context.Context, env, realm string, waiting func(context.Context)) (*Leader, error) {
	dsn := os.Getenv(env)
	if dsn == "" || realm == "" {
		return nil, errors.New("для резервирования требуется PostgreSQL и имя домена")
	}
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		return nil, e
	}
	db.SetMaxIdleConns(0)
	for {
		attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, e := db.Conn(attempt)
		if e == nil {
			var ok bool
			var pid int
			e = conn.QueryRowContext(attempt, "SELECT pg_try_advisory_lock(1935764834,hashtext($1)),pg_backend_pid()", strings.ToLower(realm)).Scan(&ok, &pid)
			cancel()
			if e == nil && ok {
				return &Leader{db, conn, pid}, nil
			}
			conn.Close()
		} else {
			cancel()
		}
		if e != nil {
			db.Close()
			return nil, errors.New("проверка блокировки PostgreSQL не пройдена")
		}
		if waiting != nil {
			c, stop := context.WithTimeout(ctx, 3*time.Second)
			waiting(c)
			stop()
		}
		select {
		case <-ctx.Done():
			db.Close()
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}
func (l *Leader) Watch(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		c, stop := context.WithTimeout(ctx, 2*time.Second)
		var ok bool
		e := l.conn.QueryRowContext(c, "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype='advisory' AND classid=1935764834 AND pid=pg_backend_pid() AND pid=$1 AND granted)", l.pid).Scan(&ok)
		stop()
		if e != nil || !ok {
			return errors.New("потеряно соединение с лидером PostgreSQL")
		}
	}
}

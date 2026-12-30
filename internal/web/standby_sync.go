package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"sambaadm/internal/config"
	"sambaadm/internal/opsdb"
)

// WaitForLeadership runs before the HTTP listener and all background workers.
func WaitForLeadership(ctx context.Context, c *config.Config) (*opsdb.Leader, error) {
	dir, env, realm := c.Server.SettingsDir, c.Server.OperationsDSNEnv, c.LDAP.BaseDN
	if !filepath.IsAbs(dir) && !c.Server.StandbySync {
		return opsdb.WaitLeader(ctx, env, realm)
	}
	host, e := os.Hostname()
	if e != nil {
		return nil, e
	}
	db, e := opsdb.Open(ctx, dir, realm, env)
	if e != nil {
		return nil, e
	}
	defer db.Close()
	leader, e := opsdb.WaitLeaderObserved(ctx, env, realm, func(wait context.Context) {
		now := time.Now().UTC()
		_, _ = db.Put(wait, "passiveConfig", host, "*", now, standbyProfile(c))
		_, _ = db.Put(wait, "passiveNode", host, "*", now, activeNode{host, now})
	})
	if e != nil {
		return nil, e
	}
	init, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	if c.Server.StandbySync {
		if e = promoteMonitor(init, db, dir); e == nil {
			e = seedMetricKeys(init, db, c)
			if e == nil {
				e = mirrorSettings(init, db, dir, true)
			}
		}
		if e != nil {
			leader.Close()
			return nil, e
		}
	}
	if e = heartbeat(init, db, host, time.Now()); e != nil {
		leader.Close()
		return nil, e
	}
	return leader, nil
}

// Only the first elected panel seeds the database. Later promotions always
// restore the typed snapshot. Local secrets and paths never enter the record.
func promoteMonitor(ctx context.Context, db *opsdb.Store, dir string) error {
	path := filepath.Join(dir, "domain-monitor.json")
	var m monitorState
	_, err := db.Get(ctx, "standby", "monitor", &m)
	if errors.Is(err, sql.ErrNoRows) {
		m.Settings.Days = 30
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			data, e := readRegular(path, 32<<20)
			if e != nil || json.Unmarshal(data, &m) != nil {
				return errOperation
			}
		}
		if m.Settings.Days < 1 || m.Settings.Days > 365 {
			return errOperation
		}
		_, err = db.Put(ctx, "standby", "monitor", "", time.Now(), m)
	}
	if err != nil {
		return err
	}
	if m.Settings.Days < 1 || m.Settings.Days > 365 {
		return errOperation
	}
	var enabled bool
	_, err = db.Get(ctx, "standby", "checkUpdates", &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		st, e := os.Lstat(filepath.Join(dir, "check-updates.enabled"))
		if e != nil && !os.IsNotExist(e) || e == nil && !st.Mode().IsRegular() {
			return errOperation
		}
		enabled = e == nil
		_, err = db.Put(ctx, "standby", "checkUpdates", "", time.Now(), enabled)
	}
	if err != nil {
		return err
	}
	if err = setUpdateFlag(dir, enabled); err != nil {
		return err
	}
	return saveHAJSON(path, m)
}

func passiveNodes(ctx context.Context, db *opsdb.Store, leader *activeNode, now time.Time) []activeNode {
	var out []activeNode
	rows, e := db.List(ctx, "passiveNode", now.Add(-30*time.Second), now.Add(time.Second), 64)
	if e != nil {
		return nil
	}
	for _, r := range rows {
		var n activeNode
		if json.Unmarshal(r.Data, &n) == nil && n.Host == r.ID && (leader == nil || leader.Host != n.Host) {
			out = append(out, n)
		}
	}
	return out
}

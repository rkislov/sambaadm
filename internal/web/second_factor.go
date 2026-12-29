package web

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pquerna/otp/totp"
	"sambaadm/internal/auth"
	"sambaadm/internal/opsdb"
)

type factorState struct {
	Last, Window int64
	Attempts     int
}

func (s *Server) secondFactor(ctx context.Context, guid string, role auth.Role, code string, force bool) bool {
	cfg := s.cfg.Auth
	if cfg.TOTPEnv == "" {
		return !force && cfg.TOTPRequired == ""
	}
	if len(guid) != 32 {
		return false
	}
	secrets := s.factorKeys
	if secrets == nil {
		return false
	}
	key, found := secrets[guid]
	if !found {
		return !force && cfg.TOTPRequired != "all" && (cfg.TOTPRequired != "privileged" || !auth.CanHelpdesk(role))
	}
	if len(code) != 6 {
		return false
	}
	db, e := s.db(ctx)
	if e != nil {
		return false
	}
	return acceptCode(ctx, db, guid, key, code, time.Now().UTC())
}

// A successful comparison must also claim the step in persistent storage.
func acceptCode(ctx context.Context, db *opsdb.Store, guid, key, code string, now time.Time) bool {
	var state factorState
	rev, e := db.Get(ctx, "factor", guid, &state)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return false
	}
	window := now.Unix() / 300
	if state.Window != window {
		state.Window = window
		state.Attempts = 0
	}
	if state.Attempts >= 5 {
		return false
	}
	step := now.Unix() / 30
	valid, err := totp.ValidateCustom(code, key, now, totp.ValidateOpts{Period: 30, Skew: 0, Digits: 6})
	ok := err == nil && valid && step > state.Last
	if ok {
		state.Last = step
		state.Attempts = 0
	} else {
		state.Attempts++
	}
	_, e = db.Put(ctx, "factor", guid, rev, now, state)
	return ok && e == nil
}

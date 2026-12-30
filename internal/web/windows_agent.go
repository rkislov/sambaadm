package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"sambaadm/internal/opsdb"
)

const windowsAgentKind = "windowsAgent"

var errOldWindows = errors.New("Уже загружен отчёт Windows за это время или более новый")

// Token creation is create-only. Rotation and revocation require the revision
// shown to the administrator so two operators cannot silently replace a key.
func changeWindowsAgent(ctx context.Context, db *opsdb.Store, in controlInput) (any, error) {
	node := strings.ToLower(strings.TrimSpace(in.ID))
	if !in.Confirm || !enrollmentDNS(node) || in.Revision == "*" {
		return nil, errOperation
	}
	if in.Action == "revokeWindows" {
		if in.Revision == "" {
			return nil, errOperation
		}
		return true, db.Delete(ctx, windowsAgentKind, node, in.Revision)
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(key[:])
	digest := sha256.Sum256([]byte(token))
	if _, err := db.Put(ctx, windowsAgentKind, node, in.Revision, time.Now(), digest); err != nil {
		return nil, err
	}
	return map[string]string{"Token": token, "Node": node}, nil
}

func saveWindows(ctx context.Context, db *opsdb.Store, item windowsInventory, now time.Time) error {
	var previous windowsInventory
	rev, err := db.Get(ctx, "windowsInventory", item.Node, &previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !item.At.After(previous.At) {
		return errOldWindows
	}
	if rev != "" {
		if item.Machine && previous.User != "" {
			item.User, item.UserPolicies, item.UserAt = previous.User, previous.UserPolicies, previous.UserAt
			if item.UserAt.IsZero() {
				item.UserAt = previous.At
			}
			for _, p := range previous.Settings {
				if p.Scope == "user" && len(item.Settings) < 2048 {
					item.Settings = append(item.Settings, p)
				}
			}
		}
		hw := func(d windowsInventory) equipment { return equipment{d.Vendor, d.Model, d.Serial, d.CPU, d.RAM} }
		item.History = changes(previous.History, item.At, hw(previous), hw(item), previous.Packages, item.Packages)
	}
	_, err = db.Put(ctx, "windowsInventory", item.Node, rev, now, item)
	return err
}

// This write-only endpoint never uses browser sessions or helper credentials.
func (s *Server) windowsReport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	node := chi.URLParam(r, "node")
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if r.TLS == nil || !ok || len(token) != 64 || !enrollmentDNS(node) {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	db, err := s.db(ctx)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	var want [32]byte
	rev, err := db.Get(ctx, windowsAgentKind, node, &want)
	got := sha256.Sum256([]byte(token))
	if err != nil || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		http.NotFound(w, r)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	now := time.Now().UTC()
	item, err := parseWindows(string(raw), now)
	if err != nil || item.Node != node || item.At.Before(now.Add(-24*time.Hour)) {
		w.WriteHeader(400)
		return
	}
	item.Source = "agent"
	// A slow upload must not keep an old credential usable after rotation.
	current, err := db.Get(ctx, windowsAgentKind, node, &want)
	if err != nil || current != rev {
		http.NotFound(w, r)
		return
	}
	if err = saveWindows(ctx, db, item, now); err != nil {
		if errors.Is(err, errOldWindows) || errors.Is(err, opsdb.Conflict) {
			w.WriteHeader(409)
			return
		}
		w.WriteHeader(503)
		return
	}
	if s.audit != nil {
		s.audit.Success(node, "inventory.windows", "report", auditPeer(r))
	}
	w.WriteHeader(http.StatusNoContent)
}

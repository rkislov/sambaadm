package web

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/minio/minio-go/v7"
	"sambaadm/internal/config"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
	"sambaadm/internal/version"
)

func standbyProfile(c *config.Config) string {
	return notificationDigest([]any{version.Version, c.Server.StandbySync, c.Server.Metrics, c.LDAP.BaseDN, c.Server.Workstations, c.Server.RenewLDAPS, c.Server.ForbiddenPackages, c.Auth.AccessGroups, c.Auth.Roles})
}
func seedMetricKeys(ctx context.Context, db *opsdb.Store, c *config.Config) error {
	s := Server{cfg: c}
	for _, slot := range []string{"", "prometheus", "zabbix"} {
		var stored metricsCredential
		_, err := db.Get(ctx, "standby", "metrics-"+slot, &stored)
		if errors.Is(err, sql.ErrNoRows) {
			key, e := s.localMetricKey(slot)
			if e != nil {
				return e
			}
			_, err = db.Put(ctx, "standby", "metrics-"+slot, "", time.Now(), key)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) verifyReceipt(ctx context.Context, db *opsdb.Store, id string) error {
	return s.readReceipt(ctx, db, id, io.Discard)
}
func (s *Server) readReceipt(ctx context.Context, db *opsdb.Store, id string, out io.Writer) error {
	var r archiveReceipt
	if _, e := db.Get(ctx, "archiveReceipt", id, &r); e != nil {
		return e
	}
	c := s.cfg.Server.Archive
	if r.Target != archiveTarget(c) || len(r.Hash) != 64 || r.Name != "sambaadm-"+r.Hash+".json" || filepath.Base(r.Name) != r.Name {
		return errOperation
	}
	var reader io.ReadCloser
	var e error
	if c.Endpoint != "" {
		client, err := archiveClient(c, nil)
		if err != nil {
			return err
		}
		reader, e = client.GetObject(ctx, c.Bucket, r.Name, minio.GetObjectOptions{})
	} else {
		if !filepath.IsAbs(c.Directory) {
			return errOperation
		}
		root, err := os.OpenRoot(c.Directory)
		if err != nil {
			return err
		}
		defer root.Close()
		st, err := root.Lstat(r.Name)
		if err != nil || !st.Mode().IsRegular() {
			return errOperation
		}
		reader, e = root.Open(r.Name)
	}
	if e != nil {
		return errOperation
	}
	defer reader.Close()
	sum := sha256.New()
	size, e := io.Copy(io.MultiWriter(sum, out), io.LimitReader(reader, 1<<30+1))
	if e != nil || size > 1<<30 || fmt.Sprintf("%x", sum.Sum(nil)) != r.Hash {
		return errors.New("Ошибка чтения или контрольной суммы копии")
	}
	return nil
}

type ownerCheck struct{ Role, Owner, State string }

func diagnoseOwners(d domainSnapshot, now time.Time) []ownerCheck {
	var checks []ownerCheck
	for _, role := range []string{"SchemaMaster", "DomainNamingMaster", "PDC", "RIDMaster", "InfrastructureMaster", "DomainDnsZonesMaster", "ForestDnsZonesMaster"} {
		check := ownerCheck{Role: role, State: "Нет данных"}
		for _, v := range d.Roles {
			if v.Role != role || v.Owner == "" {
				continue
			}
			check.Owner = v.Owner
			name := strings.Split(v.Owner, ".")[0]
			if dn, e := ldap.ParseDN(v.Owner); e == nil && len(dn.RDNs) > 1 && len(dn.RDNs[1].Attributes) == 1 {
				name = dn.RDNs[1].Attributes[0].Value
			}
			check.State = "Владелец не найден"
			for _, n := range d.Nodes {
				if !strings.EqualFold(name, strings.Split(n.Node, ".")[0]) {
					continue
				}
				check.Owner = n.Node
				switch {
				case d.At.IsZero() || now.Sub(d.At) > 15*time.Minute || d.At.After(now):
					check.State = "Устаревший снимок"
				case !n.LDAP || !n.DNS || !n.Kerberos:
					check.State = "Проверьте LDAP, DNS и Kerberos"
				case n.Replication != "healthy" && !(len(d.Nodes) == 1 && n.Replication == "no-partners"):
					check.State = "Проверьте репликацию"
				default:
					check.State = "В норме"
				}
			}
		}
		checks = append(checks, check)
	}
	return checks
}

func (s *Server) continuity(ctx context.Context, db *opsdb.Store, in controlInput, a service.EmployeeActor, secure bool) (any, error) {
	now := time.Now().UTC()
	if in.Action != "" && !secure {
		return nil, errors.New("Откройте панель по HTTPS с проверкой LDAP")
	}
	switch in.Action {
	case "handover":
		return s.handoverRequest(ctx, db, in, a)
	case "drill":
		return s.rehearsal(ctx, db, in.ID)
	case "verify":
		if e := s.verifyReceipt(ctx, db, in.ID); e != nil {
			return nil, e
		}
		return true, nil
	case "archive":
		if !slices.Contains(historyTypes, in.Kind) || in.Confirm != (in.Revision != "") {
			return nil, errOperation
		}
		raw, e := base64.StdEncoding.DecodeString(in.File)
		if e != nil || len(raw) > 2<<20 {
			return nil, errOperation
		}
		return db.ImportLegacy(ctx, in.Kind, raw, in.Revision)
	case "root":
		return s.rootPolicy(ctx, in, a)
	case "":
	default:
		return nil, errOperation
	}
	var leader activeNode
	_, _ = db.Get(ctx, "activeNode", "current", &leader)
	ready := map[string]bool{}
	for _, node := range passiveNodes(ctx, db, &leader, now) {
		var profile string
		_, e := db.Get(ctx, "passiveConfig", node.Host, &profile)
		ready[node.Host] = e == nil && profile == standbyProfile(s.cfg) && s.cfg.Server.StandbySync && now.Sub(leader.At) < time.Minute
	}
	receipts, e := records(ctx, db, "archiveReceipt", 100)
	if e != nil {
		return nil, e
	}
	var snap domainSnapshot
	if state, e := s.monitorDomain(ctx, opsInput{}, false); e == nil {
		snap = state.(domainSnapshot)
	}
	var backups []map[string]string
	for _, row := range receipts {
		var r archiveReceipt
		if json.Unmarshal(row.Data, &r) == nil && r.Target == archiveTarget(s.cfg.Server.Archive) {
			backups = append(backups, map[string]string{"ID": row.ID, "Name": r.Backup, "At": r.At.Format(time.RFC3339)})
		}
	}
	drills, e := records(ctx, db, "drill", 30)
	if e != nil {
		return nil, e
	}
	return map[string]any{"Handover": s.handover != nil, "Drills": drills, "Leader": leader, "Sync": s.cfg.Server.StandbySync, "Peers": ready, "Roles": diagnoseOwners(snap, now), "At": snap.At, "Backups": backups, "Sections": historyTypes, "Issuers": cusIssuers(), "External": s.cfg.Server.ExternalCA != ""}, nil
}

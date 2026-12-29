package web

import (
	"context"
	"slices"
	"strings"
	"unicode"

	"sambaadm/internal/service"
)

type accessCell struct {
	Share, Rule, Principal string
	Risk                   bool
}

// Samba lists may contain quoted domain groups with spaces. Preserve the
// domain separator and ignore malformed lists instead of inferring access.
func shareTokens(value string) []string {
	var fields []string
	var token strings.Builder
	quote := false
	for _, c := range value {
		switch {
		case c == '"':
			quote = !quote
		case !quote && (unicode.IsSpace(c) || c == ','):
			if token.Len() > 0 {
				fields = append(fields, token.String())
				token.Reset()
			}
		default:
			token.WriteRune(c)
		}
	}
	if quote {
		return nil
	}
	if token.Len() > 0 {
		fields = append(fields, token.String())
	}
	return fields
}
func shareRules(shares []service.Share, login string, groups []service.UserGroup) []accessCell {
	var rows []accessCell
	for _, sh := range shares {
		if login == "" {
			if sh.GuestOK {
				rows = append(rows, accessCell{sh.Name, "guest ok", "Гостевой доступ", true})
			}
			if sh.ValidUsers == "" && !sh.ReadOnly {
				rows = append(rows, accessCell{sh.Name, "read only = no", "Нет valid users", true})
			}
		}
		for _, pair := range [][2]string{{"valid users", sh.ValidUsers}, {"write list", sh.WriteList}, {"read list", sh.ReadList}} {
			for _, token := range shareTokens(pair[1]) {
				name := token[strings.LastIndex(token, "\\")+1:]
				principal := strings.TrimLeft(name, "@+&")
				if login != "" {
					explicitGroup := strings.HasPrefix(token, "@") || strings.HasPrefix(token, "+") || strings.HasPrefix(token, "&") || principal != name
					if explicitGroup {
						if !slices.ContainsFunc(groups, func(g service.UserGroup) bool { return strings.EqualFold(principal, g.Name) }) {
							continue
						}
					} else if !strings.EqualFold(name, login) {
						continue
					}
				}
				broad := strings.EqualFold(principal, "Everyone") || strings.EqualFold(principal, "Domain Users") || strings.EqualFold(principal, "Authenticated Users")
				rows = append(rows, accessCell{sh.Name, pair[0], token, broad && (pair[0] == "write list" || pair[0] == "valid users" && !sh.ReadOnly)})
			}
		}
	}
	return rows
}
func (s *Server) rights(ctx context.Context, in controlInput) (any, error) {
	if in.Action == "" {
		return []accessCell{}, nil
	}
	if in.Action != "inspect" || s.svcs == nil || s.svcs.Shares == nil || s.svcs.Users == nil {
		return nil, errOperation
	}
	login := strings.TrimSpace(in.Login)
	var groups []service.UserGroup
	if login != "" {
		u, e := s.svcs.Users.Show(ctx, login)
		if e != nil {
			return nil, e
		}
		login = u.SAMAccountName
		groups, e = s.svcs.Users.AllMemberships(ctx, login)
		if e != nil {
			return nil, e
		}
	}
	shares, e := s.svcs.Shares.ListFileShares(ctx)
	if e != nil {
		return nil, e
	}
	return shareRules(shares, login, groups), nil
}

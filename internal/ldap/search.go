package ldap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const defaultPageSize = 500

// SearchOptions controls an LDAP search.
type SearchOptions struct {
	BaseDN     string
	Filter     string
	Attributes []string
	Scope      *int           // nil = wholeSubtree
	MaxEntries int            // optional hard limit; incomplete results are never returned
	Controls   []ldap.Control // optional controls, e.g. Show Deleted
	PageSize   uint32
}

// ScopeBase returns a pointer to ldap.ScopeBaseObject.
func ScopeBase() *int {
	s := ldap.ScopeBaseObject
	return &s
}

// ScopeSubtree returns a pointer to ldap.ScopeWholeSubtree.
func ScopeSubtree() *int {
	s := ldap.ScopeWholeSubtree
	return &s
}

// Search performs a paged search and returns all entries.
func (c *Client) Search(ctx context.Context, opts SearchOptions) ([]*ldap.Entry, error) {
	return retryLDAPRead(ctx, c.service, func() ([]*ldap.Entry, error) { return c.searchOnce(ctx, opts) })
}

func retryLDAPRead[T any](ctx context.Context, service bool, read func() (T, error)) (T, error) {
	for attempt := 0; ; attempt++ {
		result, err := read()
		if err == nil || !service || attempt >= 2 || !transientLDAPRead(err) {
			return result, err
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-time.After(time.Duration(1<<attempt) * time.Second):
		}
	}
}
func transientLDAPRead(err error) bool {
	var le *ldap.Error
	if errors.As(err, &le) {
		switch le.ResultCode {
		case ldap.LDAPResultBusy, ldap.LDAPResultUnavailable, ldap.ErrorNetwork:
			return true
		default:
			return false
		}
	}
	var ne net.Error
	return errors.As(err, &ne)
}
func (c *Client) searchOnce(ctx context.Context, opts SearchOptions) ([]*ldap.Entry, error) {
	conn, err := c.Conn(ctx)
	if err != nil {
		return nil, err
	}

	base := opts.BaseDN
	if base == "" {
		base = c.cfg.BaseDN
	}
	scope := ldap.ScopeWholeSubtree
	if opts.Scope != nil {
		scope = *opts.Scope
	}
	pageSize := opts.PageSize
	if pageSize == 0 {
		pageSize = defaultPageSize
	}
	filter := opts.Filter
	if filter == "" {
		filter = "(objectClass=*)"
	}

	paging := ldap.NewControlPaging(pageSize)
	var all []*ldap.Entry

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		req := ldap.NewSearchRequest(
			base,
			scope,
			ldap.NeverDerefAliases,
			0, 0, false,
			filter,
			opts.Attributes,
			append(append([]ldap.Control{}, opts.Controls...), paging),
		)

		res, err := conn.Search(req)
		if err != nil {
			return nil, fmt.Errorf("ldap search: %w", err)
		}
		if opts.MaxEntries > 0 && len(all)+len(res.Entries) > opts.MaxEntries {
			return nil, fmt.Errorf("ldap search exceeded entry limit")
		}
		all = append(all, res.Entries...)

		pagingResult := ldap.FindControl(res.Controls, ldap.ControlTypePaging)
		if pagingResult == nil {
			break
		}
		ctrl, ok := pagingResult.(*ldap.ControlPaging)
		if !ok || len(ctrl.Cookie) == 0 {
			break
		}
		paging.SetCookie(ctrl.Cookie)
	}

	return all, nil
}

// SearchOne returns a single entry or an error if not found.
func (c *Client) SearchOne(ctx context.Context, opts SearchOptions) (*ldap.Entry, error) {
	opts.PageSize = 1
	entries, err := c.Search(ctx, opts)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, fmt.Errorf("not found"))
	}
	return entries[0], nil
}

// RootDSE reads server metadata without applying the client's default base DN.
func (c *Client) RootDSE(ctx context.Context, attrs ...string) (*ldap.Entry, error) {
	return retryLDAPRead(ctx, c.service, func() (*ldap.Entry, error) { return c.rootOnce(ctx, attrs...) })
}
func (c *Client) rootOnce(ctx context.Context, attrs ...string) (*ldap.Entry, error) {
	conn, err := c.Conn(ctx)
	if err != nil {
		return nil, err
	}
	res, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", attrs, nil))
	if err != nil {
		return nil, fmt.Errorf("read RootDSE: %w", err)
	}
	if len(res.Entries) != 1 {
		return nil, fmt.Errorf("missing RootDSE")
	}
	return res.Entries[0], nil
}

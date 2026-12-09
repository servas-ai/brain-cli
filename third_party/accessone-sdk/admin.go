// SPDX-License-Identifier: Apache-2.0
package accessone

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// AdminClient calls the tenant users/roles API as an explicitly provisioned
// admin client. It never falls back to interactive login or another tenant.
// Construct with NewAdminClient before sharing across goroutines.
type AdminClient struct {
	client  *Client
	timeout time.Duration
}

type AdminConfig struct {
	BaseURL              string
	Tenant               string
	ServiceID            string
	ServiceTokenProvider *ServiceTokenProvider
	// Token is an explicit native admin-client credential hook. Set exactly one
	// of Token and ServiceTokenProvider; it must never return a forwarded token.
	Token      func(context.Context) (string, error)
	HTTPClient *http.Client
	// Timeout bounds each request; zero defaults to 30 seconds. Mutation failures
	// after dispatch are outcome_unknown and are never automatically retried.
	Timeout time.Duration
}

func NewAdminClient(cfg AdminConfig) (*AdminClient, error) {
	if (cfg.Token == nil) == (cfg.ServiceTokenProvider == nil) {
		return nil, errors.New("exactly one native admin-client token provider is required")
	}
	if !regexp.MustCompile(`^tnt_[A-Za-z0-9_-]+$`).MatchString(cfg.Tenant) || !regexp.MustCompile(`^svc_[0-9A-HJKMNP-TV-Z]{26}$`).MatchString(cfg.ServiceID) {
		return nil, errors.New("tenant and native admin-client service ID are required")
	}
	token := cfg.Token
	if p := cfg.ServiceTokenProvider; p != nil {
		if p.base != strings.TrimRight(cfg.BaseURL, "/") || p.tenant != cfg.Tenant || p.service != cfg.ServiceID {
			return nil, errors.New("admin client and service token provider must use the same origin, tenant and service")
		}
		token = p.Token
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	c, err := NewClient(Config{BaseURL: cfg.BaseURL, Tenant: cfg.Tenant, Audience: cfg.ServiceID, MachineChannel: "native", Token: token, HTTPClient: cfg.HTTPClient})
	if err != nil {
		return nil, err
	}
	if cfg.Timeout < 0 {
		return nil, errors.New("admin request timeout must be positive")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	return &AdminClient{client: c, timeout: cfg.Timeout}, nil
}

func (c *AdminClient) request(ctx context.Context, method, path string, in, out any) error {
	if c == nil || c.client == nil {
		return refusal("accessone_unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var body []byte
	var err error
	if in != nil {
		body, err = json.Marshal(in)
		if err != nil {
			return refusal("invalid_args")
		}
	}
	token, err := c.client.Token(ctx)
	if err != nil {
		return err
	}
	if token == "" {
		return refusal("auth_required")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.client.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return refusal("invalid_args")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-AccessOne-Tenant", c.client.Tenant)
	req.Header.Set("X-AccessOne-Machine-Channel", "native")
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	unavailable := func() error {
		if method == http.MethodPost {
			return refusal("outcome_unknown")
		}
		return refusal("accessone_unavailable")
	}
	resp, err := c.client.HTTPClient.Do(req)
	if err != nil {
		return unavailable()
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		return unavailable()
	}
	var envelope struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(b, &envelope) != nil {
		return unavailable()
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || len(envelope.Error) > 0 && string(envelope.Error) != "null" {
		var apiErr Error
		if json.Unmarshal(b, &apiErr) != nil || apiErr.Code == "" || apiErr.Message == "" || apiErr.Next == "" {
			return unavailable()
		}
		return &apiErr
	}
	if out == nil || json.Unmarshal(b, out) != nil {
		return unavailable()
	}
	// Plain JSON success responses still have required contract fields. In
	// particular a missing/null items value must never mean an empty full view.
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || fields == nil {
		return unavailable()
	}
	required := []string{}
	switch out.(type) {
	case *UsersResult, *RolesResult:
		required = []string{"items"}
	case *RoleGrantsResult:
		required = []string{"snapshot", "as_of", "items"}
	case *UserView:
		required = []string{"id", "user_id", "type", "org_id", "username", "state", "mfa", "auth_methods", "last_login_source", "accessone"}
	case *UserCreateResult:
		required = []string{"operation", "created", "invited", "user"}
	case *UserInviteResult:
		required = []string{"operation", "invited", "user"}
	case *UserResult:
		required = []string{"operation", "user"}
	case *MFAResetResult:
		required = []string{"operation", "removed", "user"}
	case *SessionsEndResult:
		required = []string{"operation", "accessone", "idp"}
	case *UserOperation:
		required = []string{"operation", "kind", "state", "created_at", "updated_at", "actor_kind", "result"}
	case *RoleChangeResult:
		required = []string{"operation", "grant", "changed"}
	}
	for _, key := range required {
		v, ok := fields[key]
		if !ok || string(v) == "null" && key != "grant" {
			return unavailable()
		}
	}
	if !validAdminSuccess(fields, out) {
		return unavailable()
	}
	return nil
}

// Validate the required nested records which determine whether a mutation was
// confirmed or a paged view was complete. This intentionally permits unknown
// additive fields rather than implementing a second general schema validator.
func adminFields(raw json.RawMessage, required ...string) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	for _, key := range required {
		v, ok := m[key]
		if !ok || string(v) == "null" {
			return nil, false
		}
	}
	return m, true
}
func adminNonempty(m map[string]json.RawMessage, keys ...string) bool {
	for _, key := range keys {
		var s string
		if json.Unmarshal(m[key], &s) != nil || s == "" {
			return false
		}
	}
	return true
}
func validAdminUser(raw json.RawMessage, full bool) bool {
	keys := []string{"id", "user_id", "username", "type", "state", "org_id"}
	if full {
		keys = append(keys, "mfa", "auth_methods", "last_login_source", "accessone")
	}
	m, ok := adminFields(raw, keys...)
	if !ok || !adminNonempty(m, "id", "user_id", "username", "type", "state", "org_id") {
		return false
	}
	if full {
		if _, ok = adminFields(m["accessone"], "member"); !ok {
			return false
		}
		if !adminNonempty(m, "last_login_source") {
			return false
		}
	}
	return true
}
func validAdminGrant(raw json.RawMessage) bool {
	m, ok := adminFields(raw, "grant_id", "user", "project_id", "roles", "grant_state", "assignable", "changed_at")
	if !ok || !adminNonempty(m, "grant_id", "project_id", "grant_state", "changed_at") || !validAdminUser(m["user"], false) {
		return false
	}
	var roles []string
	if json.Unmarshal(m["roles"], &roles) != nil || roles == nil {
		return false
	}
	for _, r := range roles {
		if r == "" {
			return false
		}
	}
	return true
}
func validAdminSuccess(fields map[string]json.RawMessage, out any) bool {
	// A null cursor is malformed, not the end of a pass. Treating it as the
	// empty Go string could otherwise authorize removal from a partial view.
	if cursor, ok := fields["next_cursor"]; ok {
		var s string
		if string(cursor) == "null" || json.Unmarshal(cursor, &s) != nil {
			return false
		}
	}
	rawItems := func() ([]json.RawMessage, bool) {
		var rows []json.RawMessage
		err := json.Unmarshal(fields["items"], &rows)
		return rows, err == nil && rows != nil
	}
	switch v := out.(type) {
	case *UserView:
		raw, _ := json.Marshal(fields)
		return validAdminUser(raw, true)
	case *UsersResult:
		rows, ok := rawItems()
		if !ok {
			return false
		}
		for _, r := range rows {
			if !validAdminUser(r, true) {
				return false
			}
		}
	case *RolesResult:
		rows, ok := rawItems()
		if !ok {
			return false
		}
		for _, r := range rows {
			m, ok := adminFields(r, "project_id", "project_name", "org_id", "kind", "roles")
			if !ok || !adminNonempty(m, "project_id", "org_id", "kind") {
				return false
			}
			var roles []json.RawMessage
			if json.Unmarshal(m["roles"], &roles) != nil || roles == nil {
				return false
			}
			for _, role := range roles {
				rm, ok := adminFields(role, "key", "display_name", "assignable")
				if !ok || !adminNonempty(rm, "key") {
					return false
				}
			}
		}
	case *RoleGrantsResult:
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(v.Snapshot) || v.AsOf.IsZero() {
			return false
		}
		rows, ok := rawItems()
		if !ok {
			return false
		}
		for _, r := range rows {
			if !validAdminGrant(r) {
				return false
			}
		}
	case *RoleChangeResult:
		if !adminNonempty(fields, "operation") {
			return false
		}
		if string(fields["grant"]) != "null" && !validAdminGrant(fields["grant"]) {
			return false
		}
	case *UserCreateResult, *UserInviteResult, *UserResult, *MFAResetResult:
		if !adminNonempty(fields, "operation") || !validAdminUser(fields["user"], true) {
			return false
		}
	case *SessionsEndResult:
		if !adminNonempty(fields, "operation") {
			return false
		}
		if _, ok := adminFields(fields["accessone"], "sessions", "agents", "connections"); !ok {
			return false
		}
		m, ok := adminFields(fields["idp"], "status")
		if !ok || !adminNonempty(m, "status") {
			return false
		}
		if _, ok = m["sessions"]; !ok {
			return false
		}
	case *UserOperation:
		if !adminNonempty(fields, "operation", "kind", "state", "actor_kind") || v.CreatedAt.IsZero() || v.UpdatedAt.IsZero() {
			return false
		}
		if _, ok := adminFields(fields["result"]); !ok {
			return false
		}
	}
	return true
}

func (c *AdminClient) path(suffix string) string {
	return "/v1/tenants/" + url.PathEscape(c.client.Tenant) + suffix
}
func adminID(id string) (string, error) {
	// Path segments must never normalize into another route, even on a proxy.
	if id == "." || id == ".." || !regexp.MustCompile(`^[A-Za-z0-9._:-]{1,200}$`).MatchString(id) {
		return "", refusal("invalid_args")
	}
	return url.PathEscape(id), nil
}
func adminQuery(values map[string]string, limit int) string {
	q := url.Values{}
	for k, v := range values {
		if v != "" {
			q.Set(k, v)
		}
	}
	if limit != 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

type ListUsersInput struct {
	Query, Login, Type, State, Org, Cursor string
	Limit                                  int
}

func (c *AdminClient) ListUsers(ctx context.Context, in ListUsersInput) (*UsersResult, error) {
	var out UsersResult
	err := c.request(ctx, "GET", c.path("/users")+adminQuery(map[string]string{"query": in.Query, "login": in.Login, "type": in.Type, "state": in.State, "org": in.Org, "cursor": in.Cursor}, in.Limit), nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
func (c *AdminClient) GetUser(ctx context.Context, user string) (*UserView, error) {
	id, err := adminID(user)
	if err != nil {
		return nil, err
	}
	var out UserView
	err = c.request(ctx, "GET", c.path("/users/"+id), nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
func (c *AdminClient) CreateUser(ctx context.Context, in UserCreateInput) (*UserCreateResult, error) {
	var out UserCreateResult
	if err := c.request(ctx, "POST", c.path("/users"), in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
func adminUserPost[T any](c *AdminClient, ctx context.Context, user, action string, in any) (*T, error) {
	id, err := adminID(user)
	if err != nil {
		return nil, err
	}
	var out T
	if err = c.request(ctx, "POST", c.path("/users/"+id+"/"+action), in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
func (c *AdminClient) InviteUser(ctx context.Context, user string, in UserInviteInput) (*UserInviteResult, error) {
	return adminUserPost[UserInviteResult](c, ctx, user, "invite", in)
}
func (c *AdminClient) LockUser(ctx context.Context, user, operation string) (*UserResult, error) {
	return adminUserPost[UserResult](c, ctx, user, "lock", OperationInput{operation})
}
func (c *AdminClient) UnlockUser(ctx context.Context, user, operation string) (*UserResult, error) {
	return adminUserPost[UserResult](c, ctx, user, "unlock", OperationInput{operation})
}
func (c *AdminClient) DeactivateUser(ctx context.Context, user, operation string) (*UserResult, error) {
	return adminUserPost[UserResult](c, ctx, user, "deactivate", OperationInput{operation})
}
func (c *AdminClient) ReactivateUser(ctx context.Context, user, operation string) (*UserResult, error) {
	return adminUserPost[UserResult](c, ctx, user, "reactivate", OperationInput{operation})
}
func (c *AdminClient) ResetUserMFA(ctx context.Context, user string, in MFAResetInput) (*MFAResetResult, error) {
	return adminUserPost[MFAResetResult](c, ctx, user, "mfa/reset", in)
}
func (c *AdminClient) EndUserSessions(ctx context.Context, user, operation string) (*SessionsEndResult, error) {
	return adminUserPost[SessionsEndResult](c, ctx, user, "sessions/end", OperationInput{operation})
}
func (c *AdminClient) GetUserOperation(ctx context.Context, operation string) (*UserOperation, error) {
	return c.userOperation(ctx, operation, "", nil)
}
func (c *AdminClient) ReconcileUserOperation(ctx context.Context, operation string, in AdminReconcileInput) (*UserOperation, error) {
	return c.userOperation(ctx, operation, "/reconcile", in)
}
func (c *AdminClient) userOperation(ctx context.Context, operation, action string, in any) (*UserOperation, error) {
	id, err := adminID(operation)
	if err != nil {
		return nil, err
	}
	method := "GET"
	if action != "" {
		method = "POST"
	}
	var out UserOperation
	if err = c.request(ctx, method, c.path("/user-operations/"+id+action), in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
func (c *AdminClient) ListRoles(ctx context.Context) (*RolesResult, error) {
	var out RolesResult
	if err := c.request(ctx, "GET", c.path("/roles"), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type ListRoleGrantsInput struct {
	User, Project, Role, Org, Cursor string
	Limit                            int
}

func (c *AdminClient) ListRoleGrants(ctx context.Context, in ListRoleGrantsInput) (*RoleGrantsResult, error) {
	var out RoleGrantsResult
	err := c.request(ctx, "GET", c.path("/role-grants")+adminQuery(map[string]string{"user": in.User, "project": in.Project, "role": in.Role, "org": in.Org, "cursor": in.Cursor}, in.Limit), nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
func (c *AdminClient) AssignRoles(ctx context.Context, in RoleChangeInput) (*RoleChangeResult, error) {
	return c.changeRoles(ctx, in, "")
}
func (c *AdminClient) RevokeRoles(ctx context.Context, in RoleChangeInput) (*RoleChangeResult, error) {
	return c.changeRoles(ctx, in, "/revoke")
}
func (c *AdminClient) changeRoles(ctx context.Context, in RoleChangeInput, action string) (*RoleChangeResult, error) {
	var out RoleChangeResult
	if err := c.request(ctx, "POST", c.path("/role-grants"+action), in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAllRoleGrants returns only a completed consistent pass. A changing
// snapshot discards every previous page and restarts at most five times.
// Cursor is deliberately ignored: removal detection needs the complete pass.
func (c *AdminClient) ListAllRoleGrants(ctx context.Context, in ListRoleGrantsInput) (*RoleGrantsResult, error) {
	for restart := 0; restart <= 5; restart++ {
		in.Cursor = ""
		all := RoleGrantsResult{Items: []RoleGrant{}}
		seen := map[string]bool{}
		cursors := map[string]bool{}
		changed := false
		for {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			page, err := c.ListRoleGrants(ctx, in)
			if err != nil {
				var apiErr *Error
				if errors.As(err, &apiErr) && apiErr.Code == "invalid_args" && apiErr.Detail == "snapshot_changed" {
					changed = true
					break
				}
				return nil, err
			}
			if page.Snapshot == "" || page.AsOf.IsZero() {
				return nil, refusal("accessone_unavailable")
			}
			if all.Snapshot == "" {
				all.Snapshot = page.Snapshot
				all.AsOf = page.AsOf
			} else if all.Snapshot != page.Snapshot {
				changed = true
				break
			}
			for _, g := range page.Items {
				if g.GrantID == "" {
					return nil, refusal("accessone_unavailable")
				}
				if !seen[g.GrantID] {
					all.Items = append(all.Items, g)
					seen[g.GrantID] = true
				}
			}
			if page.NextCursor == "" {
				return &all, nil
			}
			if cursors[page.NextCursor] {
				return nil, refusal("accessone_unavailable")
			}
			cursors[page.NextCursor] = true
			in.Cursor = page.NextCursor
		}
		if !changed {
			break
		}
	}
	return nil, &Error{Code: "invalid_args", Detail: "snapshot_changed", Message: "The role grant snapshot changed repeatedly.", Next: "Retry a complete pass later; do not infer removals from partial results."}
}

// SPDX-License-Identifier: Apache-2.0
package accessone

import (
	"encoding/json"
	"time"
)

// Admin API models mirror the public FADM users/roles OpenAPI schemas.
type UserView struct {
	ID                 string         `json:"id"`
	UserID             string         `json:"user_id"`
	Type               string         `json:"type"`
	OrgID              string         `json:"org_id"`
	Username           string         `json:"username"`
	PreferredLoginName string         `json:"preferred_login_name,omitempty"`
	DisplayName        string         `json:"display_name,omitempty"`
	Email              string         `json:"email,omitempty"`
	EmailVerified      bool           `json:"email_verified,omitempty"`
	State              string         `json:"state"`
	MFA                []string       `json:"mfa"`
	AuthMethods        []string       `json:"auth_methods"`
	LastLogin          *time.Time     `json:"last_login,omitempty"`
	LastLoginSource    string         `json:"last_login_source"`
	AccessOne          UserMembership `json:"accessone"`
}
type UserMembership struct {
	Member bool    `json:"member"`
	Role   *string `json:"role,omitempty"`
}
type UsersResult struct {
	Items      []UserView `json:"items"`
	NextCursor string     `json:"next_cursor,omitempty"`
}
type UserCreateInput struct {
	Operation         string `json:"operation"`
	UserID            string `json:"user_id,omitempty"`
	OrgID             string `json:"org_id,omitempty"`
	Username          string `json:"username"`
	GivenName         string `json:"given_name"`
	FamilyName        string `json:"family_name"`
	DisplayName       string `json:"display_name,omitempty"`
	PreferredLanguage string `json:"preferred_language,omitempty"`
	Email             string `json:"email"`
	Mode              string `json:"mode"`
}
type UserCreateResult struct {
	Operation string   `json:"operation"`
	Created   bool     `json:"created"`
	Invited   bool     `json:"invited"`
	User      UserView `json:"user"`
}
type OperationInput struct {
	Operation string `json:"operation"`
}
type UserInviteInput struct {
	Operation string `json:"operation"`
	Resend    bool   `json:"resend,omitempty"`
}
type UserInviteResult struct {
	Operation string   `json:"operation"`
	Invited   bool     `json:"invited"`
	User      UserView `json:"user"`
}
type UserResult struct {
	Operation string   `json:"operation"`
	User      UserView `json:"user"`
	Changed   bool     `json:"changed,omitempty"`
}
type MFAResetInput struct {
	Operation string   `json:"operation"`
	Factors   []string `json:"factors"`
}
type MFAResetResult struct {
	Operation string   `json:"operation"`
	Removed   []string `json:"removed"`
	User      UserView `json:"user"`
}
type RevokedCounts struct {
	Sessions    int64 `json:"sessions"`
	Agents      int64 `json:"agents"`
	Connections int64 `json:"connections"`
}
type IDPSessionsResult struct {
	Sessions *int64 `json:"sessions"`
	Status   string `json:"status"`
}
type SessionsEndResult struct {
	Operation string            `json:"operation"`
	AccessOne RevokedCounts     `json:"accessone"`
	IDP       IDPSessionsResult `json:"idp"`
}
type UserOperation struct {
	Operation string          `json:"operation"`
	Kind      string          `json:"kind"`
	State     string          `json:"state"`
	User      string          `json:"user,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
	ExpiresAt *time.Time      `json:"expires_at,omitempty"`
	ActorKind string          `json:"actor_kind"`
	Result    json.RawMessage `json:"result"`
}
type AdminReconcileInput struct {
	AcceptCurrent bool `json:"accept_current,omitempty"`
	Confirm       bool `json:"confirm,omitempty"`
}
type AdminRole struct {
	Key         string `json:"key"`
	DisplayName string `json:"display_name"`
	Assignable  bool   `json:"assignable"`
}
type ProjectRoles struct {
	ProjectID      string      `json:"project_id"`
	ProjectName    string      `json:"project_name"`
	OrgID          string      `json:"org_id"`
	OrgName        string      `json:"org_name,omitempty"`
	Kind           string      `json:"kind"`
	ProjectGrantID string      `json:"project_grant_id,omitempty"`
	Roles          []AdminRole `json:"roles"`
}
type RolesResult struct {
	Items []ProjectRoles `json:"items"`
}
type RoleGrantUser struct {
	ID       string `json:"id"`
	UserID   string `json:"user_id"`
	Username string `json:"username"`
	Type     string `json:"type"`
	State    string `json:"state"`
	OrgID    string `json:"org_id"`
}
type RoleGrant struct {
	GrantID        string        `json:"grant_id"`
	User           RoleGrantUser `json:"user"`
	ProjectID      string        `json:"project_id"`
	ProjectGrantID string        `json:"project_grant_id,omitempty"`
	Roles          []string      `json:"roles"`
	GrantState     string        `json:"grant_state"`
	Assignable     bool          `json:"assignable"`
	ChangedAt      time.Time     `json:"changed_at"`
}
type RoleGrantsResult struct {
	Snapshot   string      `json:"snapshot"`
	AsOf       time.Time   `json:"as_of"`
	Items      []RoleGrant `json:"items"`
	NextCursor string      `json:"next_cursor,omitempty"`
}
type RoleChangeInput struct {
	Operation string   `json:"operation"`
	User      string   `json:"user"`
	ProjectID string   `json:"project_id"`
	OrgID     string   `json:"org_id,omitempty"`
	Roles     []string `json:"roles"`
}
type RoleChangeResult struct {
	Operation string     `json:"operation"`
	Grant     *RoleGrant `json:"grant"`
	Changed   bool       `json:"changed"`
}

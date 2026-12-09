// SPDX-License-Identifier: Apache-2.0
package accessone

import "time"

// Credential is value-free team-vault metadata. revision includes ACL changes;
// value_revision identifies the separately stored OpenBao KV v2 version.
type Credential struct {
	CredentialID  string    `json:"credential_id"`
	TenantID      string    `json:"tenant_id"`
	TeamID        string    `json:"team_id"`
	Name          string    `json:"name"`
	Username      string    `json:"username"`
	URL           string    `json:"url"`
	Critical      bool      `json:"critical"`
	Revision      uint64    `json:"revision"`
	ValueRevision uint64    `json:"value_revision"`
	OwnerUserID   string    `json:"owner_user_id"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// CredentialValue enters only through explicit human write operations. Never
// log its JSON representation; fmt diagnostics are redacted.
type CredentialValue struct {
	Password   string `json:"password,omitempty"`
	TOTPSecret string `json:"totp_secret,omitempty"`
}

func (CredentialValue) String() string   { return vaultRedacted("CredentialValue") }
func (CredentialValue) GoString() string { return vaultRedacted("CredentialValue") }

type CredentialWrite struct {
	CredentialID     string          `json:"credential_id"`
	TeamID           string          `json:"team_id"`
	Name             string          `json:"name"`
	Username         string          `json:"username"`
	URL              string          `json:"url"`
	Critical         bool            `json:"critical"`
	Value            CredentialValue `json:"value"`
	ExpectedRevision uint64          `json:"expected_revision,omitempty"`
	IdempotencyKey   string          `json:"idempotency_key"`
}

func (CredentialWrite) String() string   { return vaultRedacted("CredentialWrite") }
func (CredentialWrite) GoString() string { return vaultRedacted("CredentialWrite") }

type CredentialAction struct {
	Action           string `json:"action"`
	ExpectedRevision uint64 `json:"expected_revision"`
	IdempotencyKey   string `json:"idempotency_key"`
	Target           string `json:"target"`
}

type CredentialActionResult struct {
	CredentialID string     `json:"credential_id"`
	Action       string     `json:"action"`
	Revision     uint64     `json:"revision"`
	Value        string     `json:"value"`
	ValidUntil   *time.Time `json:"valid_until,omitempty"`
}

func (CredentialActionResult) String() string   { return vaultRedacted("CredentialActionResult") }
func (CredentialActionResult) GoString() string { return vaultRedacted("CredentialActionResult") }

type CredentialShare struct {
	PrincipalType    string `json:"principal_type"`
	PrincipalID      string `json:"principal_id"`
	Permission       string `json:"permission,omitempty"`
	ExpectedRevision uint64 `json:"expected_revision"`
	IdempotencyKey   string `json:"idempotency_key"`
}

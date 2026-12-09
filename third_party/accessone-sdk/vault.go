// SPDX-License-Identifier: Apache-2.0
package accessone

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// VaultConfig supplies only a human's separately stored session. It must never
// return a machine, agent or forwarded caller token. The server verifies the
// human issuer, audience, session and membership on every operation.
type VaultConfig struct {
	BaseURL    string
	Tenant     string
	HumanToken func(context.Context) (string, error)
	HTTPClient *http.Client
	Timeout    time.Duration
}

// VaultClient is the human Credential API v1 client. It makes no automatic
// retries and never sends values or credentials to a redirect destination.
// Construction does not establish authorization; the server decides each action.
type VaultClient struct {
	base, tenant string
	humanToken   func(context.Context) (string, error)
	http         *http.Client
	timeout      time.Duration
	agentOnly    bool
}

var vaultTenantID = regexp.MustCompile(`^tnt_[A-Za-z0-9._:-]{1,255}$`)
var vaultGeneratedID = regexp.MustCompile(`^[a-z]+_[0-7][0-9A-HJKMNP-TV-Z]{25}$`)

func NewVaultClient(cfg VaultConfig) (*VaultClient, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Path != "" && u.Path != "/" || strings.ContainsAny(cfg.BaseURL, "\\ \r\n\t") || strings.HasSuffix(u.Hostname(), ".") {
		return nil, refusal("invalid_args")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return nil, refusal("invalid_args")
	}
	if !vaultTenantID.MatchString(cfg.Tenant) || cfg.HumanToken == nil || cfg.Timeout < 0 {
		return nil, refusal("invalid_args")
	}
	hc := http.Client{Timeout: 15 * time.Second}
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	return &VaultClient{base: strings.TrimSuffix(u.String(), "/"), tenant: cfg.Tenant, humanToken: cfg.HumanToken, http: &hc, timeout: cfg.Timeout}, nil
}

func vaultAgentToken(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	} // Opaque ZITADEL human tokens remain supported.
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	_, act := fields["act"]
	return act
}

func (c *VaultClient) request(ctx context.Context, method, path string, in, out any) error {
	if c == nil || c.http == nil || c.humanToken == nil {
		return vaultError("accessone_unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var body []byte
	var err error
	if in != nil {
		body, err = json.Marshal(in)
		if err != nil {
			return vaultError("invalid_args")
		}
	}
	defer func() {
		for i := range body {
			body[i] = 0
		}
	}()
	token, err := c.humanToken(ctx)
	if err != nil || token == "" || len(token) > 65536 || strings.ContainsAny(token, " \r\n\t") {
		return vaultError("auth_required")
	}
	if vaultAgentToken(token) != c.agentOnly {
		return vaultError("forbidden")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return vaultError("invalid_args")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-AccessOne-Tenant", c.tenant)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	uncertain := func() error {
		if method == http.MethodGet {
			return vaultError("accessone_unavailable")
		}
		return vaultError("outcome_unknown")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return uncertain()
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	if err != nil || len(raw) > 1<<20 {
		return uncertain()
	}
	if _, err := StrictJSONDepth(raw, 24); err != nil {
		return uncertain()
	}
	var env map[string]json.RawMessage
	if json.Unmarshal(raw, &env) != nil || env == nil {
		return uncertain()
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var code string
		if json.Unmarshal(env["error"], &code) != nil {
			return uncertain()
		}
		// Deliberately reconstruct every error. Upstream body/message/next/details
		// may contain submitted values and are never exposed to the caller.
		e := vaultError(code)
		var requestID string
		if e.Code == "approval_required" && json.Unmarshal(env["request_id"], &requestID) == nil && vaultID(requestID, "req_") {
			e.RequestID = requestID
			command := "access approve " + requestID + " --once"
			e.HumanCommand = &command
		}
		return e
	}
	if e, ok := env["error"]; !ok || string(e) != "null" {
		return uncertain()
	}
	if !vaultSuccessShape(env, path) {
		return uncertain()
	}
	if out == nil || json.Unmarshal(raw, out) != nil {
		return uncertain()
	}
	return nil
}

func vaultError(code string) *Error {
	message, next := "The credential service is unavailable. Nothing was executed.", "Retry after the credential service is ready."
	switch code {
	case "auth_required":
		message, next = "A separate human login is required. Nothing was executed.", "The human must sign in on their own computer."
	case "forbidden", "revoked", "tenant_disabled", "user_disabled":
		message, next = "This credential action is not authorized. Nothing was executed.", "Ask the credential owner to review access."
	case "invalid_args":
		message, next = "The credential arguments are invalid. Nothing was executed.", "Read the Credential API v1 contract and correct the arguments."
	case "args_mismatch":
		message, next = "The credential revision or bound action changed. Nothing was executed.", "Reload metadata and authorize the intended current revision."
	case "approval_required":
		message, next = "This critical credential action needs approval. Nothing was executed.", "Ask an authorized human to review the exact action."
	case "approval_denied", "approval_expired", "grant_expired", "grant_used":
		message, next = "This credential authorization cannot be used. Nothing was executed.", "Request a new authorization for the intended action."
	case "outcome_unknown":
		message, next = "The credential operation outcome is unknown; it may have executed.", "Inspect metadata and audit before retrying with the same idempotency key."
	case "accessone_unavailable":
	default:
		code = "accessone_unavailable"
	}
	return &Error{Code: code, Message: message, Next: next}
}

// Redacted wrappers protect diagnostics using fmt; JSON is intentionally the
// wire representation and may contain a value only on explicit human actions.
func vaultRedacted(kind string) string { return fmt.Sprintf("%s{redacted}", kind) }

func vaultID(s, prefix string) bool {
	return strings.HasPrefix(s, prefix) && vaultGeneratedID.MatchString(s)
}
func vaultKey(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}
func (c *VaultClient) validCredential(v Credential) bool {
	return v.TenantID == c.tenant && vaultID(v.CredentialID, "crd_") && vaultID(v.TeamID, "team_") && v.Revision > 0 && v.ValueRevision > 0 && v.OwnerUserID != "" && !v.UpdatedAt.IsZero()
}

// VaultListOptions narrows a value-free catalog page. After is the last
// credential_id from the previous page; it is scoped to the same team filter.
type VaultListOptions struct {
	TeamID string
	After  string
}
type CredentialPage struct {
	Items      []Credential `json:"items"`
	NextCursor *string      `json:"next_cursor"`
}

// ListCredentialsPage returns at most 200 currently authorized records.
func (c *VaultClient) ListCredentialsPage(ctx context.Context, in VaultListOptions) (CredentialPage, error) {
	var out CredentialPage
	if c == nil {
		return out, vaultError("accessone_unavailable")
	}
	q := url.Values{}
	if in.TeamID != "" {
		if !vaultID(in.TeamID, "team_") {
			return out, vaultError("invalid_args")
		}
		q.Set("team_id", in.TeamID)
	}
	if in.After != "" {
		if !vaultID(in.After, "crd_") {
			return out, vaultError("invalid_args")
		}
		q.Set("after", in.After)
	}
	path := "/v1/credentials"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	if err := c.request(ctx, http.MethodGet, path, nil, &out); err != nil {
		return CredentialPage{}, err
	}
	if out.Items == nil || len(out.Items) > 200 {
		return CredentialPage{}, vaultError("accessone_unavailable")
	}
	last := in.After
	for _, item := range out.Items {
		if !c.validCredential(item) || in.TeamID != "" && item.TeamID != in.TeamID || item.CredentialID <= last {
			return CredentialPage{}, vaultError("accessone_unavailable")
		}
		last = item.CredentialID
	}
	if out.NextCursor != nil && (len(out.Items) == 0 || *out.NextCursor != last || !vaultID(*out.NextCursor, "crd_")) {
		return CredentialPage{}, vaultError("accessone_unavailable")
	}
	return out, nil
}

// ListCredentials traverses metadata pages without retrying any failed request.
// A changed catalog is an online view, not a transactionally stable snapshot.
// Use ListCredentialsPage for explicit navigation; no partial list is returned
// on failure or when the 10000-item convenience bound is exceeded.
func (c *VaultClient) ListCredentials(ctx context.Context, team string) ([]Credential, error) {
	result := []Credential{}
	after := ""
	for len(result) <= 10000 {
		page, err := c.ListCredentialsPage(ctx, VaultListOptions{TeamID: team, After: after})
		if err != nil {
			return nil, err
		}
		result = append(result, page.Items...)
		if len(result) > 10000 {
			return nil, vaultError("accessone_unavailable")
		}
		if page.NextCursor == nil {
			return result, nil
		}
		after = *page.NextCursor
	}
	return nil, vaultError("accessone_unavailable")
}

func (c *VaultClient) GetCredential(ctx context.Context, id string) (Credential, error) {
	var out struct {
		Credential Credential `json:"credential"`
	}
	if !vaultID(id, "crd_") {
		return out.Credential, vaultError("invalid_args")
	}
	err := c.request(ctx, http.MethodGet, "/v1/credentials/"+id, nil, &out)
	if err == nil && (!c.validCredential(out.Credential) || out.Credential.CredentialID != id) {
		err = vaultError("accessone_unavailable")
	}
	if err != nil {
		return Credential{}, err
	}
	return out.Credential, nil
}

func validCredentialWrite(in CredentialWrite) bool {
	return vaultID(in.CredentialID, "crd_") && vaultID(in.TeamID, "team_") && len(in.Name) > 0 && len(in.Name) <= 256 && len(in.Username) <= 1024 && len(in.URL) <= 2048 && vaultKey(in.IdempotencyKey) && len(in.Value.Password)+len(in.Value.TOTPSecret) > 0 && len(in.Value.Password)+len(in.Value.TOTPSecret) <= 65536 && len(in.Value.TOTPSecret) <= 512
}
func (c *VaultClient) writeCredential(ctx context.Context, method, path string, in CredentialWrite) (Credential, error) {
	var out struct {
		Credential Credential `json:"credential"`
	}
	if !validCredentialWrite(in) || method == http.MethodPost && in.ExpectedRevision != 0 || method == http.MethodPut && in.ExpectedRevision == 0 || in.ExpectedRevision > 9007199254740991 {
		return out.Credential, vaultError("invalid_args")
	}
	err := c.request(ctx, method, path, in, &out)
	if err == nil && (!c.validCredential(out.Credential) || out.Credential.CredentialID != in.CredentialID || out.Credential.TeamID != in.TeamID) {
		err = vaultError("outcome_unknown")
	}
	if err != nil {
		return Credential{}, err
	}
	return out.Credential, nil
}

// CreateCredential requires a stable client-generated ID and idempotency key.
// A lost response must be reconciled with the same ID/key, never an implicit retry.
func (c *VaultClient) CreateCredential(ctx context.Context, in CredentialWrite) (Credential, error) {
	return c.writeCredential(ctx, http.MethodPost, "/v1/credentials", in)
}
func (c *VaultClient) UpdateCredential(ctx context.Context, in CredentialWrite) (Credential, error) {
	return c.writeCredential(ctx, http.MethodPut, "/v1/credentials/"+in.CredentialID, in)
}

// CredentialAction performs exactly one authorized view, copy or TOTP operation.
// It never retries. Once consumed, the same action key must fail grant_used.
func (c *VaultClient) CredentialAction(ctx context.Context, id string, in CredentialAction) (CredentialActionResult, error) {
	var out CredentialActionResult
	if !vaultID(id, "crd_") || in.ExpectedRevision == 0 || in.ExpectedRevision > 9007199254740991 || !vaultKey(in.IdempotencyKey) || (in.Action != "view" && in.Action != "copy" && in.Action != "totp") || in.Action == "copy" && in.Target != "human-clipboard" || in.Action != "copy" && in.Target != "human-display" {
		return out, vaultError("invalid_args")
	}
	err := c.request(ctx, http.MethodPost, "/v1/credentials/"+id+"/actions", in, &out)
	if err == nil && (out.CredentialID != id || out.Action != in.Action || out.Revision != in.ExpectedRevision || in.Action == "totp" && (out.ValidUntil == nil || out.ValidUntil.IsZero() || !regexp.MustCompile(`^[0-9]{6}$`).MatchString(out.Value)) || len(out.Value) > 65536) {
		err = vaultError("outcome_unknown")
	}
	if err != nil {
		return CredentialActionResult{}, err
	}
	return out, nil
}

func (c *VaultClient) changeCredentialShare(ctx context.Context, method, id string, in CredentialShare) (Credential, error) {
	var out struct {
		Credential Credential `json:"credential"`
	}
	prefix := map[string]string{"user": "usr_", "team": "team_", "agent": "agt_"}[in.PrincipalType]
	principalOK := prefix != "" && strings.HasPrefix(in.PrincipalID, prefix) && len(in.PrincipalID) > len(prefix) && !strings.ContainsAny(in.PrincipalID, "/\\ \r\n\t")
	if !vaultID(id, "crd_") || !principalOK || in.ExpectedRevision == 0 || in.ExpectedRevision > 9007199254740991 || !vaultKey(in.IdempotencyKey) || method == http.MethodPut && (in.Permission != "read" && in.Permission != "write" && in.Permission != "manage") || method == http.MethodDelete && in.Permission != "" {
		return out.Credential, vaultError("invalid_args")
	}
	err := c.request(ctx, method, "/v1/credentials/"+id+"/shares", in, &out)
	if err == nil && (!c.validCredential(out.Credential) || out.Credential.CredentialID != id) {
		err = vaultError("outcome_unknown")
	}
	if err != nil {
		return Credential{}, err
	}
	return out.Credential, nil
}
func (c *VaultClient) ShareCredential(ctx context.Context, id string, in CredentialShare) (Credential, error) {
	return c.changeCredentialShare(ctx, http.MethodPut, id, in)
}
func (c *VaultClient) RevokeCredentialShare(ctx context.Context, id string, in CredentialShare) (Credential, error) {
	return c.changeCredentialShare(ctx, http.MethodDelete, id, in)
}

func vaultRequired(raw json.RawMessage, keys ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	for _, key := range keys {
		value, ok := fields[key]
		if !ok || string(value) == "null" {
			return false
		}
	}
	return true
}
func vaultSuccessShape(fields map[string]json.RawMessage, path string) bool {
	if strings.HasSuffix(path, "/execute") {
		for key := range fields {
			switch key {
			case "error", "message", "next", "human_command", "retry_command", "credential_id", "action", "revision", "target", "executed":
			default:
				return false
			}
		}
		raw, _ := json.Marshal(fields)
		return vaultRequired(raw, "credential_id", "action", "revision", "target", "executed")
	}
	credentialKeys := []string{"credential_id", "tenant_id", "team_id", "name", "username", "url", "critical", "revision", "value_revision", "owner_user_id", "updated_at"}
	if strings.HasSuffix(path, "/actions") {
		raw, _ := json.Marshal(fields)
		return vaultRequired(raw, "credential_id", "action", "revision", "value")
	}
	if path == "/v1/credentials" || strings.HasPrefix(path, "/v1/credentials?") {
		if items, ok := fields["items"]; ok {
			if _, ok := fields["next_cursor"]; !ok {
				return false
			}
			var list []json.RawMessage
			if string(items) == "null" || json.Unmarshal(items, &list) != nil {
				return false
			}
			for _, item := range list {
				if !vaultRequired(item, credentialKeys...) {
					return false
				}
			}
			return true
		}
	}
	return vaultRequired(fields["credential"], credentialKeys...)
}

// SPDX-License-Identifier: Apache-2.0
package accessone

import (
	"context"
	"net/http"
	"regexp"
	"time"
)

// AgentVaultConfig loads only the caller's normal SyncLogin agent session.
// A human or service-machine token cannot authorize agent execution.
type AgentVaultConfig struct {
	BaseURL    string
	Tenant     string
	AgentToken func(context.Context) (string, error)
	HTTPClient *http.Client
	Timeout    time.Duration
}

// AgentVaultClient exposes action execution only. It has no value-read methods.
// No operation is automatically retried, including after a lost response.
type AgentVaultClient struct{ transport *VaultClient }

func NewAgentVaultClient(cfg AgentVaultConfig) (*AgentVaultClient, error) {
	c, err := NewVaultClient(VaultConfig{BaseURL: cfg.BaseURL, Tenant: cfg.Tenant, HumanToken: cfg.AgentToken, HTTPClient: cfg.HTTPClient, Timeout: cfg.Timeout})
	if err != nil {
		return nil, err
	}
	c.agentOnly = true
	return &AgentVaultClient{transport: c}, nil
}

// CredentialExecution binds one operation to an operator-registered destination.
// Target is an opaque registry ID, never a URL, header, script or browser selector.
type CredentialExecution struct {
	Action           string `json:"action"`
	ExpectedRevision uint64 `json:"expected_revision"`
	IdempotencyKey   string `json:"idempotency_key"`
	Target           string `json:"target"`
}

// CredentialExecutionResult is a value-free execution receipt. A TOTP execution
// applies a derived code inside the trusted boundary and never returns the code.
type CredentialExecutionResult struct {
	CredentialID string `json:"credential_id"`
	Action       string `json:"action"`
	Revision     uint64 `json:"revision"`
	Target       string `json:"target"`
	Executed     bool   `json:"executed"`
}

var vaultExecutionTarget = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (c *AgentVaultClient) ExecuteCredential(ctx context.Context, id string, in CredentialExecution) (CredentialExecutionResult, error) {
	var out CredentialExecutionResult
	if c == nil || c.transport == nil {
		return out, vaultError("accessone_unavailable")
	}
	if !vaultID(id, "crd_") || (in.Action != "inject" && in.Action != "totp") || in.ExpectedRevision == 0 || in.ExpectedRevision > 9007199254740991 || !vaultKey(in.IdempotencyKey) || !vaultExecutionTarget.MatchString(in.Target) {
		return out, vaultError("invalid_args")
	}
	err := c.transport.request(ctx, http.MethodPost, "/v1/credentials/"+id+"/execute", in, &out)
	if err == nil && (out.CredentialID != id || out.Action != in.Action || out.Revision != in.ExpectedRevision || out.Target != in.Target || !out.Executed) {
		err = vaultError("outcome_unknown")
	}
	if err != nil {
		if apiErr, ok := err.(*Error); ok {
			switch apiErr.Code {
			case "auth_required":
				apiErr.Message = "An agent login is required. Nothing was executed."
				apiErr.Next = "Run synclogin login and relay its verification instructions to the human."
			case "outcome_unknown":
				apiErr.Next = "Do not retry this operation with the same or a new key. Ask a trusted operator to inspect the action and audit."
			}
		}
		return CredentialExecutionResult{}, err
	}
	return out, nil
}

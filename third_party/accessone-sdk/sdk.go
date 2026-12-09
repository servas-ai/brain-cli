package accessone

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/servas-ai/accessone/sdk/go/aodigest"
	"github.com/servas-ai/accessone/sdk/go/aogrant"
	"time"
)

type Call = aodigest.Call
type Parsed = aodigest.Parsed
type Claims = aogrant.Claims
type Act = aogrant.Act
type Signer = aogrant.Signer
type JWK = aogrant.JWK
type JWKS = aogrant.JWKS
type KeyCache = aogrant.KeyCache
type Verifier = aogrant.Verifier
type Revocations = aogrant.Revocations
type RevocationEntry = aogrant.RevocationEntry
type RevocationPage = aogrant.RevocationPage

var Digest = aodigest.Digest
var DigestJSON = aodigest.DigestJSON
var ParseJSON = aodigest.ParseJSON
var StrictJSON = aodigest.StrictJSON
var StrictJSONDepth = aodigest.StrictJSONDepth
var PublicJWK = aogrant.PublicJWK
var NewRevocations = aogrant.NewRevocations

// Error is the common API refusal. Unknown codes remain refusals.
type Error struct {
	DecisionID   string  `json:"decision_id,omitempty"`
	Code         string  `json:"error"`
	Message      string  `json:"message"`
	Next         string  `json:"next"`
	HumanCommand *string `json:"human_command"`
	RetryCommand *string `json:"retry_command"`
	RequestID    string  `json:"request_id,omitempty"`
	// ApprovalURL is for the human only: the web page to review and decide
	// RequestID. Show it; never open it as an agent.
	ApprovalURL    string          `json:"approval_url,omitempty"`
	LoginURL       string          `json:"login_url,omitempty"`
	UserCode       string          `json:"user_code,omitempty"`
	ExpiresInS     int64           `json:"expires_in_s,omitempty"`
	RetryAfterS    int64           `json:"retry_after_s,omitempty"`
	StatusCommand  string          `json:"status_command,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	Quota          json.RawMessage `json:"quota,omitempty"`
	Detail         string          `json:"detail,omitempty"`
	// Use is the recorded operation when check refuses an already started key.
	Use *Use `json:"use,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }
func ErrCode(err error) string {
	var apiErr *Error
	if errors.As(err, &apiErr) {
		return apiErr.Code
	}
	if c := aogrant.ErrCode(err); c != "" {
		return c
	}
	if aodigest.Code(err) != "" {
		return "invalid_args"
	}
	return ""
}
func refusal(code string) *Error {
	if code == "outcome_unknown" {
		return &Error{Code: code, Message: "The operation outcome is unknown; it may have executed.", Next: "Check the operation status; never retry blindly or use a new idempotency key."}
	}
	return &Error{Code: code, Message: "Authorization failed. Nothing was executed.", Next: "Correct the cause before retrying the same operation."}
}

type CheckInput struct {
	Tenant         string           `json:"tenant"`
	AgentToken     string           `json:"agent_token"`
	Operation      json.RawMessage  `json:"operation"`
	IdempotencyKey string           `json:"idempotency_key"`
	Reason         string           `json:"reason,omitempty"`
	BudgetAmounts  map[string]int64 `json:"budget_amounts,omitempty"`
}
type Derived struct {
	ActionClass string `json:"action_class"`
	Risk        string `json:"risk"`
}
type CheckResult struct {
	DecisionID           string     `json:"decision_id,omitempty"`
	Grant                string     `json:"grant"`
	Derived              Derived    `json:"derived"`
	ReservationID        string     `json:"reservation_id,omitempty"`
	ReservationExpiresAt *time.Time `json:"reservation_expires_at,omitempty"`
}
type ConsumeReceipt struct {
	GrantID    string `json:"grant_id"`
	ConsumeID  string `json:"consume_id"`
	ConsumedAt string `json:"consumed_at"`
}

// VerifyGrant verifies the cryptographic and operation binding offline. For
// single-use grants, callers must additionally invoke Consume before execution.
func VerifyGrant(ctx context.Context, v *Verifier, token string, operation []byte) (*Claims, error) {
	return v.Verify(ctx, token, operation)
}

// MCPGrantMetaKey is the tools/call params._meta key in which the AccessOne
// MCP router forwards the signed grant of exactly that call to its upstream.
const MCPGrantMetaKey = "accessone/grant"

// VerifyMCPCall verifies the grant the MCP router forwarded with one
// tools/call, offline, against the call the upstream actually received:
// capability is the reviewed capability the upstream maps its tool to,
// namespace its registered service namespace, tool the upstream tool name and
// args the received arguments. Claims carry sub (the human), act and, inside
// a service-delegated task or on the call that opened one, tsk. The router has
// already recorded the use online: never call Consume for these grants.
func VerifyMCPCall(ctx context.Context, v *Verifier, grant, capability, namespace, tenant, tool string, args json.RawMessage) (*Claims, error) {
	if grant == "" || tenant == "" || namespace == "" || tool == "" {
		return nil, &aogrant.GrantError{Code: aogrant.CodeForbidden, Msg: "missing MCP grant binding"}
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	op, err := json.Marshal(struct {
		Capability string          `json:"capability"`
		Resource   string          `json:"resource"`
		Args       json.RawMessage `json:"args"`
	}{capability, namespace + ":mcp/" + tenant + "/tool/" + tool, args})
	if err != nil {
		return nil, err
	}
	return v.Verify(ctx, grant, op)
}

// HTTPStatus maps the frozen v1 error catalog. An unknown decision stays denied.
func HTTPStatus(code string) int {
	if x, ok := errorCodes[code]; ok {
		return x[0]
	}
	return 503
}

// ToolExitCode returns the shared AccessOne tool exit; unknown errors fail closed.
func ToolExitCode(code string) int {
	if x, ok := errorCodes[code]; ok {
		return x[1]
	}
	return 89
}

var errorCodes = map[string][2]int{
	"auth_required": {401, 80}, "approval_required": {403, 81}, "approval_denied": {403, 82},
	"approval_expired": {410, 83}, "grant_expired": {410, 84}, "grant_used": {409, 84},
	"args_mismatch": {409, 84}, "revoked": {403, 85}, "forbidden": {403, 86},
	"outcome_unknown": {504, 88}, "accessone_unavailable": {503, 89}, "quota_exceeded": {403, 87},
	"invalid_args": {400, 86}, "capability_unavailable": {409, 86}, "tenant_disabled": {403, 86}, "user_disabled": {403, 86},
	"task_revoked": {403, 85}, "task_expired": {410, 83},
	"run_budget_exceeded": {403, 87}, "program_unavailable": {409, 86},
}

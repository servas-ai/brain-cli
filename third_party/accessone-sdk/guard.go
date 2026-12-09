package accessone

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// OperationIdentity binds durable execution to the signed principal and the
// operation's idempotency key. Digest is a value bound to Key(), not part of Key().
// A changed digest under an existing key must be refused by the operation store.
type OperationIdentity struct {
	Tenant         string `json:"tenant"`
	Service        string `json:"service"`
	User           string `json:"user"`
	Agent          string `json:"agent"`
	Capability     string `json:"capability"`
	IdempotencyKey string `json:"idempotency_key"`
	Digest         string `json:"digest"`
}

// Key returns a collision-free scope stable across fresh JWT IDs. Persist its
// bound Digest and effect state atomically; retain uncertain states for recovery.
func (i OperationIdentity) Key() string { i.Digest = ""; b, _ := json.Marshal(i); return string(b) }

// GuardConfig normalizes once. ClaimOperation must atomically and durably claim
// identity.Key(), bind its digest, and return false for an already claimed or
// uncertain operation. It is required for all mutations and single-use grants.
// The callback must reject a changed digest under the same key, never overwrite
// it. It must persist the effect outcome for status/reconciliation after failure.
//
// Ledger replaces ClaimOperation with AccessOne's durable use record
// (BeginOperation): the tool keeps no execution state. Lease optionally
// requests an operation lease; the handler obtains it via Started(ctx) and
// must call Finish. A replay is refused with grant_used.
type GuardConfig struct {
	Build          func(*http.Request) (CheckInput, string, error)
	ClaimOperation func(context.Context, OperationIdentity) (bool, error)
	Ledger         bool
	Lease          *LeaseSpec
}
type operationKey struct{}
type startedKey struct{}

// Started returns the ledger use of a Guard with Ledger enabled.
func Started(ctx context.Context) (*StartedOperation, bool) {
	v, ok := ctx.Value(startedKey{}).(*StartedOperation)
	return v, ok
}

// Operation returns the verified normalized operation. Execute these arguments,
// rather than re-reading or independently defaulting raw request input.
func Operation(ctx context.Context) (json.RawMessage, bool) {
	v, ok := ctx.Value(operationKey{}).(json.RawMessage)
	return v, ok
}

// Guard authorizes every request immediately and never waits for a human decision.
func (c *Client) Guard(cfg GuardConfig, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deny := func(e error) {
			code := ErrCode(e)
			if code == "" {
				code = "accessone_unavailable"
			}
			out := refusal(code)
			var apiErr *Error
			if errors.As(e, &apiErr) {
				out = apiErr
			}
			status := HTTPStatus(code)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(out)
		}
		if cfg.Build == nil || next == nil {
			deny(refusal("accessone_unavailable"))
			return
		}
		in, id, e := cfg.Build(r)
		if e != nil {
			deny(e)
			return
		}
		out, e := c.Check(r.Context(), in)
		if e != nil {
			deny(e)
			return
		}
		if cfg.Ledger {
			switch out.Derived.ActionClass {
			case "READ", "WRITE", "SEND", "EXECUTE", "DELETE", "ADMIN":
			default:
				deny(refusal("forbidden"))
				return
			}
			started, e := c.beginOperation(r.Context(), out.Grant, in.Operation, in.IdempotencyKey, cfg.Lease, out.Derived.Risk)
			if e != nil {
				deny(e)
				return
			}
			if started.Replay {
				deny(refusal("grant_used"))
				return
			}
			ctx := context.WithValue(r.Context(), operationKey{}, append(json.RawMessage(nil), in.Operation...))
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, startedKey{}, started)))
			return
		}
		cl, e := c.VerifyGrant(r.Context(), out.Grant, in.Operation, id)
		if e != nil {
			deny(e)
			return
		}
		class := out.Derived.ActionClass
		if out.Derived.Risk != cl.Risk {
			deny(refusal("forbidden"))
			return
		}
		switch class {
		case "READ", "WRITE", "SEND", "EXECUTE", "DELETE", "ADMIN":
		default:
			deny(refusal("forbidden"))
			return
		}
		if class != "READ" || *cl.SingleUse {
			if cfg.ClaimOperation == nil {
				deny(refusal("accessone_unavailable"))
				return
			}
			aud, _ := cl.Aud.(string)
			agent := ""
			if cl.Act != nil {
				agent = cl.Act.Sub
			}
			identity := OperationIdentity{Tenant: cl.Tnt, Service: aud, User: cl.Sub, Agent: agent, Capability: cl.Cap, IdempotencyKey: in.IdempotencyKey, Digest: cl.Digest}
			ok, e := cfg.ClaimOperation(r.Context(), identity)
			if e != nil {
				deny(refusal("accessone_unavailable"))
				return
			}
			if !ok {
				deny(refusal("grant_used"))
				return
			}
		}

		op := append(json.RawMessage(nil), in.Operation...)
		ctx := context.WithValue(r.Context(), operationKey{}, op)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

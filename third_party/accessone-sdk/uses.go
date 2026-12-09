package accessone

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strings"
	"time"
)

// Stateless PEP helpers. AccessOne's ledger records whether an operation
// already started (one use per grant and per idempotency key, window use
// limits) and holds the operation lease, so a tool keeps no execution state in
// memory and any replica or a restarted process gets the same answer.

// LeaseRule limits one low-level call (step) inside an operation lease.
type LeaseRule struct {
	Max      int64    `json:"max,omitempty"`      // 0 = unlimited
	Requires []string `json:"requires,omitempty"` // steps recorded before
	Final    bool     `json:"final,omitempty"`    // closes the lease
}

// LeaseSpec is the allowed sub-call set of one operation.
// TTLSeconds (1..60, default 60) slides with every verification;
// MaxSeconds (1..900, default 900) is the absolute lifetime.
type LeaseSpec struct {
	Steps      map[string]LeaseRule `json:"steps"`
	TTLSeconds int64                `json:"ttl_seconds,omitempty"`
	MaxSeconds int64                `json:"max_seconds,omitempty"`
}

// Lease is the server-side lease state.
type Lease struct {
	ID           string               `json:"id"`
	UseID        string               `json:"use_id"`
	State        string               `json:"state"`
	Steps        map[string]LeaseRule `json:"steps"`
	Counts       map[string]int64     `json:"counts"`
	Bindings     map[string]string    `json:"bindings"`
	TTLSeconds   int64                `json:"ttl_seconds"`
	ExpiresAt    time.Time            `json:"expires_at"`
	MaxExpiresAt time.Time            `json:"max_expires_at"`
}

// Use is the durable record of one started operation.
type Use struct {
	ID             string         `json:"id"`
	GrantID        string         `json:"grant_id"`
	RequestID      string         `json:"request_id,omitempty"`
	IdempotencyKey string         `json:"idempotency_key"`
	Digest         string         `json:"digest"`
	Capability     string         `json:"capability"`
	Agent          string         `json:"agent"`
	Outcome        string         `json:"outcome"` // pending, succeeded, failed, unknown
	Result         map[string]any `json:"result,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	SettledAt      *time.Time     `json:"settled_at,omitempty"`
	WindowUses     int64          `json:"window_uses,omitempty"`
	WindowMaxUses  int64          `json:"window_max_uses,omitempty"`
	LeaseID        string         `json:"lease_id,omitempty"`
}

// UseResult reports a first use (Replay false: execute exactly once) or a
// recorded replay (Replay true: never execute again; report Use.Outcome).
type UseResult struct {
	Replay     bool   `json:"replay"`
	Use        Use    `json:"use"`
	Lease      *Lease `json:"lease,omitempty"`
	LeaseToken string `json:"lease_token,omitempty"`
}

// RecordUse records the use of grantID for the operation key immediately
// before the first effect. A lost response is retried once with the same key;
// the server returns the same use, so a retry never starts a second effect.
func (c *Client) RecordUse(ctx context.Context, grantID, digest, key string, lease *LeaseSpec) (*UseResult, error) {
	if !strings.HasPrefix(grantID, "grt_") || key == "" || len(key) > 256 || !strings.HasPrefix(digest, "sha256:") {
		return nil, refusal("invalid_args")
	}
	attempt := make([]byte, 16)
	if _, e := rand.Read(attempt); e != nil {
		return nil, refusal("accessone_unavailable")
	}
	// The attempt ID lets this call's own retry get the first-use answer back.
	in := map[string]any{"idempotency_key": key, "digest": digest, "attempt_id": hex.EncodeToString(attempt)}
	if lease != nil {
		in["lease"] = lease
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		b, e := c.request(ctx, "POST", "/v1/grants/"+url.PathEscape(grantID)+"/uses", in, true, 2*time.Second)
		if e != nil {
			last = e
			if ErrCode(e) == "accessone_unavailable" && ctx.Err() == nil {
				continue
			}
			return nil, e
		}
		var out UseResult
		if e = decodeSuccess(b, &out); e != nil {
			return nil, e
		}
		if out.Use.ID == "" || out.Use.GrantID == "" || out.Use.IdempotencyKey != key || out.Use.Digest != digest {
			return nil, refusal("accessone_unavailable")
		}
		if !out.Replay && (out.Use.GrantID != grantID || out.Use.Outcome != "pending") {
			return nil, refusal("accessone_unavailable")
		}
		if !out.Replay && lease != nil && (out.Lease == nil || out.LeaseToken == "" || LeaseID(out.LeaseToken) != out.Lease.ID) {
			return nil, refusal("accessone_unavailable")
		}
		return &out, nil
	}
	return nil, last
}

// SettleUse records the effect's outcome (succeeded, failed or unknown) and
// an optional small result for later replays. It closes the lease.
func (c *Client) SettleUse(ctx context.Context, useID, outcome string, result map[string]any) (*UseResult, error) {
	if !strings.HasPrefix(useID, "use_") || outcome != "succeeded" && outcome != "failed" && outcome != "unknown" {
		return nil, refusal("invalid_args")
	}
	in := map[string]any{"outcome": outcome}
	if result != nil {
		in["result"] = result
	}
	b, e := c.request(ctx, "POST", "/v1/uses/"+url.PathEscape(useID)+"/outcome", in, true, 5*time.Second)
	if e != nil {
		return nil, e
	}
	var out UseResult
	if e = decodeSuccess(b, &out); e != nil {
		return nil, e
	}
	if out.Use.ID != useID {
		return nil, refusal("accessone_unavailable")
	}
	return &out, nil
}

// LeaseID returns the lease ID embedded in a lease token.
func LeaseID(token string) string {
	id, _, ok := strings.Cut(token, ".")
	if !ok || !strings.HasPrefix(id, "lse_") {
		return ""
	}
	return id
}

// VerifyLease verifies the lease token and, with a non-empty step, records
// that low-level call (and write-once bindings) before the PEP performs it.
// Any error means: do not perform the call.
func (c *Client) VerifyLease(ctx context.Context, token, step string, bind map[string]string) (*Lease, error) {
	id := LeaseID(token)
	if id == "" || len(token) > 256 {
		return nil, refusal("invalid_args")
	}
	in := map[string]any{"lease_token": token}
	if step != "" {
		in["step"] = step
	}
	if len(bind) > 0 {
		in["bind"] = bind
	}
	b, e := c.request(ctx, "POST", "/v1/leases/"+url.PathEscape(id)+"/verify", in, true, 2*time.Second)
	if e != nil {
		return nil, e
	}
	var out struct {
		Lease Lease `json:"lease"`
	}
	if e = decodeSuccess(b, &out); e != nil {
		return nil, e
	}
	if out.Lease.ID != id || out.Lease.State == "" || step != "" && out.Lease.Counts[step] < 1 {
		return nil, refusal("accessone_unavailable")
	}
	return &out.Lease, nil
}

// StartedOperation is the outcome of BeginOperation.
type StartedOperation struct {
	Claims *Claims
	UseResult
	client *Client
}

// BeginOperation verifies the grant offline against the normalized operation
// and then records its use in the ledger. It replaces in-process JTI fences,
// consume receipts and lease maps. If Replay is true the operation already
// started (possibly in another process or replica): do not execute; report
// Use.Outcome/Use.Result. Otherwise execute exactly once, calling Step before
// each low-level call when a lease was requested, and Finish afterwards.
func (c *Client) BeginOperation(ctx context.Context, grant string, operation []byte, key string, lease *LeaseSpec) (*StartedOperation, error) {
	return c.beginOperation(ctx, grant, operation, key, lease, "")
}
func (c *Client) beginOperation(ctx context.Context, grant string, operation []byte, key string, lease *LeaseSpec, risk string) (*StartedOperation, error) {
	if c == nil || c.Verifier == nil {
		return nil, refusal("accessone_unavailable")
	}
	cl, e := c.Verifier.Verify(ctx, grant, operation)
	if e != nil {
		return nil, e
	}
	if cl.Tnt != c.Tenant || risk != "" && cl.Risk != risk {
		return nil, refusal("forbidden")
	}
	use, e := c.RecordUse(ctx, cl.Jti, cl.Digest, key, lease)
	if e != nil {
		return nil, e
	}
	return &StartedOperation{Claims: cl, UseResult: *use, client: c}, nil
}

// Step verifies and records one low-level call inside the operation lease.
func (o *StartedOperation) Step(ctx context.Context, step string, bind map[string]string) (*Lease, error) {
	if o == nil || o.Replay || o.LeaseToken == "" {
		return nil, refusal("forbidden")
	}
	return o.client.VerifyLease(ctx, o.LeaseToken, step, bind)
}

// Finish records the outcome. Use "unknown" when the effect may have happened.
func (o *StartedOperation) Finish(ctx context.Context, outcome string, result map[string]any) (*UseResult, error) {
	if o == nil || o.Replay {
		return nil, refusal("forbidden")
	}
	return o.client.SettleUse(ctx, o.Use.ID, outcome, result)
}

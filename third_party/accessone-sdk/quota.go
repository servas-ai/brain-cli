package accessone

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const safeQuotaInteger int64 = 9007199254740991

var quotaReservationID = regexp.MustCompile(`^rsv_[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
var quotaBudgetID = regexp.MustCompile(`^[a-z][a-z0-9_-]*\.[a-z][a-z0-9_-]*\.[a-z][a-z0-9_.-]*$`)

// QuotaReservation is accounting state, never permission to repeat an effect.
type QuotaReservation struct {
	ID        string           `json:"id"`
	Tenant    string           `json:"tenant"`
	Agent     string           `json:"agent"`
	Amounts   map[string]int64 `json:"amounts"`
	State     string           `json:"state"`
	ExpiresAt time.Time        `json:"expires_at"`
}

// QuotaCommitInput reports an already completed effect. Persist this receipt and
// replay its exact values after a lost response; never repeat the tool effect.
// Resource identifies creation; OwnerAgent is required for delegated reservations and empty for direct humans.
type QuotaCommitInput struct {
	ReceiptID  string           `json:"receipt_id"`
	Used       map[string]int64 `json:"used"`
	Resource   string           `json:"resource,omitempty"`
	OwnerAgent string           `json:"owner_agent,omitempty"`
}

// ReconcileCursor must be acquired before starting the complete live listing.
type ReconcileCursor struct {
	Cursor    int64  `json:"cursor"`
	Tenant    string `json:"tenant"`
	ServiceID string `json:"service_id"`
}

// ResourceSnapshot describes one live resource. Missing/unknown owner is charged
// tenant-only; a reservation ID allows recovery of a lost commit receipt.
type ResourceSnapshot struct {
	ResourceID    string           `json:"resource_id"`
	Owner         string           `json:"owner,omitempty"`
	ReservationID string           `json:"reservation_id,omitempty"`
	Amounts       map[string]int64 `json:"amounts"`
}

// ReconcileInput is one immutable, complete listing. Retain it for exact replay
// when a submission has an uncertain outcome. Cursor is causal, not a timestamp.
type ReconcileInput struct {
	Tenant     string             `json:"tenant"`
	SnapshotID string             `json:"snapshot_id"`
	Cursor     int64              `json:"cursor"`
	Resources  []ResourceSnapshot `json:"resources"`
	ObservedAt *time.Time         `json:"observed_at,omitempty"`
}
type ReconcileResult struct {
	Corrected    bool      `json:"corrected"`
	Warning      *string   `json:"warning"`
	ReconciledAt time.Time `json:"reconciled_at"`
}

func quotaAmounts(values map[string]int64) bool {
	if len(values) == 0 {
		return false
	}
	for budget, n := range values {
		if !quotaBudgetID.MatchString(budget) || n < 0 || n > safeQuotaInteger {
			return false
		}
	}
	return true
}
func receiptID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// quotaMutation uses the ordinary machine-authenticated request path. Any lost or
// malformed mutation response is uncertain; no automatic effect retry is made.
func (c *Client) quotaMutation(ctx context.Context, path string, input, out any) error {
	if c == nil || c.HTTPClient == nil {
		return refusal("accessone_unavailable")
	}
	raw, e := c.request(ctx, "POST", path, input, true, 10*time.Second)
	if e != nil {
		if ErrCode(e) == "accessone_unavailable" {
			return quotaUnknown()
		}
		return e
	}
	if _, e = StrictJSONDepth(raw, 40); e != nil {
		return quotaUnknown()
	}
	if e = decodeSuccess(raw, out); e != nil {
		return quotaUnknown()
	}
	return nil
}
func quotaUnknown() *Error {
	return &Error{Code: "outcome_unknown", Message: "The accounting response was lost; the receipt or snapshot may have applied.", Next: "Keep the original receipt or complete snapshot and inspect or replay that exact accounting record; never repeat the tool effect."}
}
func (c *Client) reservationResponse(ctx context.Context, path, reservationID string, input any) (*QuotaReservation, error) {
	var out struct {
		Reservation QuotaReservation `json:"reservation"`
	}
	if e := c.quotaMutation(ctx, path, input, &out); e != nil {
		return nil, e
	}
	r := out.Reservation
	if r.ID != reservationID || r.Tenant != c.Tenant || (r.Agent != "" && !strings.HasPrefix(r.Agent, "agt_")) || !quotaAmounts(r.Amounts) || r.ExpiresAt.IsZero() {
		return nil, quotaUnknown()
	}
	switch r.State {
	case "reserved", "committed", "released", "expired":
	default:
		return nil, quotaUnknown()
	}
	return &r, nil
}

// AdmitQuota durably charges a live reservation before native dispatch. It does
// not authorize an effect. RecordUse must happen first, then verify the execution
// lease before dispatch. Persist receiptIDValue before calling; after uncertainty
// replay only this accounting receipt, never the native operation. The PEP must
// retain a durable dispatch fence. Free the namespace:quota/tenant/operation/rsv
// charge only after fencing native work and reconciling actual resource usage.
func (c *Client) AdmitQuota(ctx context.Context, reservationID, receiptIDValue string) (*QuotaReservation, error) {
	return c.admitQuota(ctx, reservationID, receiptIDValue, "")
}

// AdmitOwnedQuota additionally requires that existingResource is a live native
// resource already owned by the reservation agent, user and quota path. This
// guard does not change native ownership or usage and is checked on replay.
func (c *Client) AdmitOwnedQuota(ctx context.Context, reservationID, receiptIDValue, existingResource string) (*QuotaReservation, error) {
	if existingResource == "" || len(existingResource) > 1024 {
		return nil, refusal("invalid_args")
	}
	return c.admitQuota(ctx, reservationID, receiptIDValue, existingResource)
}

func (c *Client) admitQuota(ctx context.Context, reservationID, receiptIDValue, existingResource string) (*QuotaReservation, error) {
	if !quotaReservationID.MatchString(reservationID) || !receiptID(receiptIDValue) {
		return nil, refusal("invalid_args")
	}
	in := struct {
		ReceiptID        string `json:"receipt_id"`
		ExistingResource string `json:"existing_resource,omitempty"`
	}{receiptIDValue, existingResource}
	out, err := c.reservationResponse(ctx, "/v1/quota/reservations/"+url.PathEscape(reservationID)+"/admit", reservationID, in)
	if err != nil {
		return nil, err
	}
	if out.State != "committed" {
		return nil, quotaUnknown()
	}
	return out, nil
}

// CommitQuota records actual usage even after reservation expiry. Usage above
// the reservation is still reported truthfully and audited by the server.
func (c *Client) CommitQuota(ctx context.Context, reservationID string, in QuotaCommitInput) (*QuotaReservation, error) {
	if !quotaReservationID.MatchString(reservationID) || !receiptID(in.ReceiptID) || !quotaAmounts(in.Used) || (in.Resource == "" && in.OwnerAgent != "") {
		return nil, refusal("invalid_args")
	}
	if in.OwnerAgent != "" && !strings.HasPrefix(in.OwnerAgent, "agt_") {
		return nil, refusal("invalid_args")
	}
	return c.reservationResponse(ctx, "/v1/quota/reservations/"+url.PathEscape(reservationID)+"/commit", reservationID, in)
}

// ReleaseQuota reports confirmed no-effect. Do not release uncertain operations;
// retain them for status/reconciliation. It cannot free committed usage.
func (c *Client) ReleaseQuota(ctx context.Context, reservationID, receiptIDValue string) (*QuotaReservation, error) {
	if !quotaReservationID.MatchString(reservationID) || !receiptID(receiptIDValue) {
		return nil, refusal("invalid_args")
	}
	return c.reservationResponse(ctx, "/v1/quota/reservations/"+url.PathEscape(reservationID)+"/release", reservationID, struct {
		ReceiptID string `json:"receipt_id"`
	}{receiptIDValue})
}

// FreeQuota reports a confirmed removed resource and preserves its tombstone.
func (c *Client) FreeQuota(ctx context.Context, resourceID, receiptIDValue string) error {
	if c == nil {
		return refusal("accessone_unavailable")
	}
	if resourceID == "" || !receiptID(receiptIDValue) {
		return refusal("invalid_args")
	}
	return c.quotaMutation(ctx, "/v1/quota/free", struct {
		Tenant     string `json:"tenant"`
		ResourceID string `json:"resource_id"`
		ReceiptID  string `json:"receipt_id"`
	}{c.Tenant, resourceID, receiptIDValue}, &struct{}{})
}

// BeginReconcile acquires the service/tenant cursor immediately before listing.
func (c *Client) BeginReconcile(ctx context.Context) (*ReconcileCursor, error) {
	if c == nil || c.Verifier == nil {
		return nil, refusal("accessone_unavailable")
	}
	var out ReconcileCursor
	if e := c.quotaMutation(ctx, "/v1/quota/reconcile/begin", struct {
		Tenant string `json:"tenant"`
	}{c.Tenant}, &out); e != nil {
		return nil, e
	}
	if out.Tenant != c.Tenant || out.ServiceID != c.Verifier.Audience || out.Cursor < 0 || out.Cursor > safeQuotaInteger {
		return nil, quotaUnknown()
	}
	return &out, nil
}

// ReconcileQuota submits exactly one complete listing. This low-level form also
// permits replay of the same persisted snapshot after an uncertain response.
func (c *Client) ReconcileQuota(ctx context.Context, in ReconcileInput) (*ReconcileResult, error) {
	if c == nil {
		return nil, refusal("accessone_unavailable")
	}
	if in.Tenant != c.Tenant {
		return nil, refusal("forbidden")
	}
	if !receiptID(in.SnapshotID) || in.Cursor < 0 || in.Cursor > safeQuotaInteger || in.Resources == nil {
		return nil, refusal("invalid_args")
	}
	seen := map[string]bool{}
	for _, r := range in.Resources {
		if r.ResourceID == "" || seen[r.ResourceID] || !quotaAmounts(r.Amounts) || r.ReservationID != "" && !quotaReservationID.MatchString(r.ReservationID) {
			return nil, refusal("invalid_args")
		}
		seen[r.ResourceID] = true
	}
	var out ReconcileResult
	if e := c.quotaMutation(ctx, "/v1/quota/reconcile", in, &out); e != nil {
		return nil, e
	}
	if out.ReconciledAt.IsZero() {
		return nil, quotaUnknown()
	}
	return &out, nil
}

// Reconcile obtains a cursor, calls list exactly once and submits only if list
// succeeds. list must finish every page and return ALL live resources. It must
// return an error for a partial listing. No tool effect or receipt is retried.
// For durable exact snapshot replay, use BeginReconcile and ReconcileQuota.
func (c *Client) Reconcile(ctx context.Context, snapshotID string, list func(context.Context) ([]ResourceSnapshot, error)) (*ReconcileResult, error) {
	if !receiptID(snapshotID) || list == nil {
		return nil, refusal("invalid_args")
	}
	cursor, e := c.BeginReconcile(ctx)
	if e != nil {
		return nil, e
	}
	resources, e := list(ctx)
	if e != nil {
		return nil, e
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	if resources == nil {
		resources = []ResourceSnapshot{}
	}
	return c.ReconcileQuota(ctx, ReconcileInput{Tenant: cursor.Tenant, SnapshotID: snapshotID, Cursor: cursor.Cursor, Resources: resources})
}

// ReconcileEvery runs one complete reconciliation immediately, then serially at
// interval (zero selects five minutes), until cancellation. It never overlaps
// list callbacks. Errors go to onError; a failed/partial listing is never sent.
func (c *Client) ReconcileEvery(ctx context.Context, interval time.Duration, list func(context.Context) ([]ResourceSnapshot, error), onError func(error)) {
	if interval < 0 || list == nil {
		if onError != nil {
			onError(refusal("invalid_args"))
		}
		return
	}
	if interval == 0 {
		interval = 5 * time.Minute
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		random := make([]byte, 18)
		if _, e := rand.Read(random); e != nil {
			if onError != nil {
				onError(e)
			}
		} else {
			_, e = c.Reconcile(ctx, "snapshot_"+base64.RawURLEncoding.EncodeToString(random), list)
			if e != nil && ctx.Err() == nil && onError != nil {
				onError(e)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

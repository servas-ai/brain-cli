package accessone

import (
	"context"
	"encoding/json"
	"time"
)

// RegisterManifest submits the immutable manifest before a tool starts serving.
// Registration is idempotent for the same version and content. Success means the
// proposal was recorded, never that a capability has been approved. Every tool
// operation must still call Check. Only the tool's machine token is sent.
func (c *Client) RegisterManifest(ctx context.Context, manifest []byte) error {
	if len(manifest) == 0 || len(manifest) > 1<<20 {
		return refusal("invalid_args")
	}
	if _, err := StrictJSONDepth(manifest, 32); err != nil {
		return refusal("invalid_args")
	}
	var value map[string]json.RawMessage
	if json.Unmarshal(manifest, &value) != nil || value == nil {
		return refusal("invalid_args")
	}
	var audience string
	if json.Unmarshal(value["audience"], &audience) != nil || c == nil || c.Verifier == nil || audience != c.Verifier.Audience {
		return refusal("forbidden")
	}
	raw, err := c.request(ctx, "POST", "/v1/capabilities/register", struct {
		Manifest json.RawMessage `json:"manifest"`
	}{manifest}, true, 10*time.Second)
	if err != nil {
		return err
	}
	if _, err = StrictJSONDepth(raw, 40); err != nil {
		return refusal("accessone_unavailable")
	}
	var out struct {
		Items []json.RawMessage `json:"items"`
	}
	if err = decodeSuccess(raw, &out); err != nil {
		return err
	}
	if out.Items == nil {
		return refusal("accessone_unavailable")
	}
	return nil
}

// SPDX-License-Identifier: Apache-2.0
package accessone

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var callerUser = regexp.MustCompile(`^usr_[A-Za-z0-9_-]+$`)
var callerAgent = regexp.MustCompile(`^agt_[0-9A-HJKMNP-TV-Z]{26}$`)

// VerifyCallerGrant verifies the operation grant and binds its human/agent
// principal to the caller's live session at this client's pinned AccessOne
// origin. Unlike VerifyGrant, it rejects a valid grant for another principal
// BEFORE consuming a single-use grant. callerToken is never a machine token.
// This does not replace Check, RecordUse, execution leases or effect deduplication.
// Call at the authorization boundary; do not cache the returned session identity.
func (c *Client) VerifyCallerGrant(ctx context.Context, callerToken, grant string, operation []byte, consumeID string) (*Claims, error) {
	cl, err := c.VerifyCaller(ctx, callerToken, grant, operation)
	if err != nil {
		return nil, err
	}
	if *cl.SingleUse {
		if _, err = c.Consume(ctx, cl.Jti, cl.Digest, consumeID); err != nil {
			return nil, err
		}
	}
	return cl, nil
}

// VerifyCaller binds a cryptographically verified operation grant to the live
// caller without consuming or recording its use. Ledger adapters must call
// RecordUse/BeginOperation after this check and deduplicate the effect normally.
func (c *Client) VerifyCaller(ctx context.Context, callerToken, grant string, operation []byte) (*Claims, error) {
	if c == nil || c.Verifier == nil || c.HTTPClient == nil {
		return nil, refusal("accessone_unavailable")
	}
	if callerToken == "" || len(callerToken) > 32768 || strings.ContainsAny(callerToken, " \t\r\n") {
		return nil, refusal("auth_required")
	}
	cl, err := c.Verifier.Verify(ctx, grant, operation)
	if err != nil {
		return nil, err
	}
	if cl.Tnt != c.Tenant {
		return nil, refusal("forbidden")
	}
	profile, err := c.CheckCaller(ctx, callerToken)
	if err != nil {
		return nil, err
	}
	if profile.Subject != cl.Sub {
		return nil, refusal("forbidden")
	}
	switch profile.Kind {
	case "human":
		if profile.Agent != nil || cl.Act != nil {
			return nil, refusal("forbidden")
		}
	case "agent":
		if profile.Agent == nil || !callerAgent.MatchString(*profile.Agent) || cl.Act == nil || cl.Act.Sub != *profile.Agent {
			return nil, refusal("forbidden")
		}
	default:
		return nil, refusal("forbidden")
	}
	// Introspection may take time: recheck expiry and known revocations before consumption.
	cl, err = c.Verifier.Verify(ctx, grant, operation)
	if err != nil {
		return nil, err
	}

	return cl, nil
}

// Caller is a live identity bound to one authenticated service. It grants no
// permission to execute an operation and must not be cached as authorization.
type Caller struct {
	Kind, Tenant, Subject, Service string
	Agent                          *string
}

// CheckCaller verifies a human/agent caller through the authenticated service
// channel without requiring or creating an operation grant. Services such as
// connection brokers can use it at their identity boundary; effects still need
// their normal Check/grant/ledger authorization.
func (c *Client) CheckCaller(ctx context.Context, callerToken string) (*Caller, error) {
	if c == nil || c.Verifier == nil || c.HTTPClient == nil {
		return nil, refusal("accessone_unavailable")
	}
	if callerToken == "" || len(callerToken) > 32768 || strings.ContainsAny(callerToken, " \t\r\n") {
		return nil, refusal("auth_required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"caller_token": callerToken})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/caller/check", bytes.NewReader(body))
	if err != nil {
		return nil, refusal("accessone_unavailable")
	}
	if c.Token == nil {
		return nil, refusal("auth_required")
	}
	machine, err := c.Token(ctx)
	if err != nil {
		if code := ErrCode(err); code != "" {
			return nil, refusal(code)
		}
		return nil, refusal("auth_required")
	}
	if machine == "" {
		return nil, refusal("auth_required")
	}
	req.Header.Set("Authorization", "Bearer "+machine)
	if c.MachineChannel != "" {
		req.Header.Set("X-AccessOne-Machine-Channel", c.MachineChannel)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AccessOne-Tenant", c.Tenant)
	req.Header.Set("Accept", "application/json")
	// Keep this boundary closed even if a caller replaces HTTPClient after construction.
	hc := *c.HTTPClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, refusal("accessone_unavailable")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return nil, refusal("accessone_unavailable")
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, refusal("auth_required")
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, refusal("forbidden")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, refusal("accessone_unavailable")
	}
	if _, err = StrictJSON(raw); err != nil {
		return nil, refusal("accessone_unavailable")
	}
	var profile Caller
	if err = decodeSuccess(raw, &profile); err != nil {
		return nil, err
	}

	if profile.Service != c.Verifier.Audience || profile.Tenant != c.Tenant || !callerUser.MatchString(profile.Subject) {
		return nil, refusal("forbidden")
	}
	switch profile.Kind {
	case "human":
		if profile.Agent != nil {
			return nil, refusal("forbidden")
		}
	case "agent":
		if profile.Agent == nil || !callerAgent.MatchString(*profile.Agent) {
			return nil, refusal("forbidden")
		}
	default:
		return nil, refusal("forbidden")
	}
	return &profile, nil
}

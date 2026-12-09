package accessone

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Client authenticates exclusively as the owning service's machine identity.
// Token returns its explicit machine credential (native ServiceTokenProvider or
// separately configured legacy bearer), never the forwarded caller token.
// Construct via NewClient before sharing across goroutines.
type Client struct {
	// MachineChannel pins native or legacy authentication without cross-channel fallback.
	MachineChannel string
	BaseURL        string
	Tenant         string
	Token          func(context.Context) (string, error)
	HTTPClient     *http.Client
	Verifier       *Verifier
}
type Config struct {
	// MachineChannel must be "native" for ServiceTokenProvider. Empty preserves transitional dispatch.
	MachineChannel string
	// GrantIssuer pins an explicitly configured grant origin. Empty preserves the existing origin.
	GrantIssuer string
	BaseURL     string
	Tenant      string
	Audience    string
	Token       func(context.Context) (string, error)
	HTTPClient  *http.Client
}

func NewClient(cfg Config) (*Client, error) {
	if cfg.MachineChannel != "" && cfg.MachineChannel != "native" && cfg.MachineChannel != "legacy" {
		return nil, errors.New("invalid machine authentication channel")
	}
	u, e := url.Parse(cfg.BaseURL)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("invalid AccessOne URL")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || !(u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
			return nil, errors.New("AccessOne requires HTTPS")
		}
	}
	if !strings.HasPrefix(cfg.Tenant, "tnt_") || len(cfg.Tenant) <= 4 || !strings.HasPrefix(cfg.Audience, "svc_") || len(cfg.Audience) <= 4 || cfg.Token == nil {
		return nil, errors.New("tenant, service audience and machine token provider are required")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	// A redirect must never forward a machine credential to another origin.
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c := &Client{MachineChannel: cfg.MachineChannel, BaseURL: strings.TrimRight(cfg.BaseURL, "/"), Tenant: cfg.Tenant, Token: cfg.Token, HTTPClient: &cp}
	issuer := cfg.GrantIssuer
	if issuer == "" {
		issuer = "https://access.servas.ai"
	}
	issuerURL, issuerErr := url.Parse(issuer)
	if issuerErr != nil || issuerURL.Scheme != "https" || issuerURL.Hostname() == "" || issuerURL.User != nil || issuerURL.Path != "" || issuerURL.RawQuery != "" || issuerURL.ForceQuery || issuerURL.Fragment != "" || issuerURL.Host != strings.ToLower(issuerURL.Host) || issuerURL.Port() == "443" || strings.ContainsAny(issuer, "\\ \r\n\t") {
		return nil, errors.New("invalid grant issuer origin")
	}
	c.Verifier = &Verifier{Issuer: issuer, Audience: cfg.Audience, Tenant: cfg.Tenant, Revocations: NewRevocations()}
	c.Verifier.Keys = &KeyCache{Fetch: func(ctx context.Context) ([]byte, error) {
		return c.request(ctx, "GET", "/.well-known/jwks.json", nil, false, 2*time.Second)
	}}
	return c, nil
}
func (c *Client) request(ctx context.Context, method, path string, input any, authenticated bool, timeout time.Duration) ([]byte, error) {
	if c == nil || c.HTTPClient == nil {
		return nil, refusal("accessone_unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var b []byte
	var err error
	if input != nil {
		var body bytes.Buffer
		encoder := json.NewEncoder(&body)
		encoder.SetEscapeHTML(false)
		err = encoder.Encode(input)
		b = body.Bytes()
		if err != nil {
			return nil, refusal("invalid_args")
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, refusal("accessone_unavailable")
	}
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authenticated {
		if c.Token == nil {
			return nil, refusal("auth_required")
		}
		token, e := c.Token(ctx)
		if e != nil {
			if code := ErrCode(e); code != "" {
				return nil, refusal(code)
			}
			return nil, refusal("auth_required")
		}
		if token == "" {
			return nil, refusal("auth_required")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if c.MachineChannel != "" {
			req.Header.Set("X-AccessOne-Machine-Channel", c.MachineChannel)
		}
		req.Header.Set("X-AccessOne-Tenant", c.Tenant)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, refusal("accessone_unavailable")
	}
	defer resp.Body.Close()
	b, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil || len(b) > 1<<20 {
		return nil, refusal("accessone_unavailable")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var e Error
		if json.Unmarshal(b, &e) != nil || e.Code == "" || e.Message == "" || e.Next == "" {
			return nil, refusal("accessone_unavailable")
		}
		return nil, &e
	}
	if !json.Valid(b) {
		return nil, refusal("accessone_unavailable")
	}
	return b, nil
}
func decodeSuccess(b []byte, out any) error {
	var env struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
		Next    string          `json:"next"`
	}
	if json.Unmarshal(b, &env) != nil || string(env.Error) != "null" || env.Message == "" || env.Next == "" {
		return refusal("accessone_unavailable")
	}
	if json.Unmarshal(b, out) != nil {
		return refusal("accessone_unavailable")
	}
	return nil
}
func (c *Client) Check(ctx context.Context, in CheckInput) (*CheckResult, error) {
	if in.Tenant != c.Tenant {
		return nil, refusal("forbidden")
	}
	if _, e := ParseJSON(in.Operation); e != nil {
		return nil, refusal("invalid_args")
	}
	if in.AgentToken == "" || in.IdempotencyKey == "" || len(in.IdempotencyKey) > 256 {
		return nil, refusal("invalid_args")
	}
	b, e := c.request(ctx, "POST", "/v1/check", in, true, 5*time.Second)
	if e != nil {
		return nil, e
	}
	var out CheckResult
	if e = decodeSuccess(b, &out); e != nil {
		return nil, e
	}
	if out.Grant == "" {
		return nil, refusal("accessone_unavailable")
	}
	return &out, nil
}

// Consume retries a lost/unavailable response once with the same consumeID.
// Repeated receipts do not permit repeated effects: persist an operation record.
func (c *Client) Consume(ctx context.Context, grantID, digest, consumeID string) (*ConsumeReceipt, error) {
	if consumeID == "" || len(consumeID) > 128 || !strings.HasPrefix(grantID, "grt_") {
		return nil, refusal("invalid_args")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		b, e := c.request(ctx, "POST", "/v1/grants/"+url.PathEscape(grantID)+"/consume", map[string]string{"digest": digest, "consume_id": consumeID}, true, 2*time.Second)
		if e != nil {
			last = e
			if ErrCode(e) == "accessone_unavailable" && ctx.Err() == nil {
				continue
			}
			return nil, e
		}
		var result struct {
			Receipt ConsumeReceipt `json:"receipt"`
		}
		if e = decodeSuccess(b, &result); e != nil {
			return nil, e
		}
		if result.Receipt.GrantID != grantID || result.Receipt.ConsumeID != consumeID || result.Receipt.ConsumedAt == "" {
			return nil, refusal("accessone_unavailable")
		}
		return &result.Receipt, nil
	}
	return nil, last
}

// VerifyGrant binds an issued grant to the operation and consumes single-use
// grants online. Tools still must atomically deduplicate their own first effect.
func (c *Client) VerifyGrant(ctx context.Context, token string, operation []byte, consumeID string) (*Claims, error) {
	if c.Verifier == nil {
		return nil, refusal("accessone_unavailable")
	}
	cl, e := c.Verifier.Verify(ctx, token, operation)
	if e != nil {
		return nil, e
	}
	if cl.Tnt != c.Tenant {
		return nil, refusal("forbidden")
	}
	if *cl.SingleUse {
		if _, e = c.Consume(ctx, cl.Jti, cl.Digest, consumeID); e != nil {
			return nil, e
		}
	}
	return cl, nil
}
func (c *Client) PollRevocations(ctx context.Context) error {
	if c.Verifier == nil || c.Verifier.Revocations == nil {
		return refusal("accessone_unavailable")
	}
	r := c.Verifier.Revocations
	cursor := r.Cursor()
	b, e := c.request(ctx, "GET", fmt.Sprintf("/v1/revocations?after=%d", cursor), nil, true, 2*time.Second)
	if e != nil {
		return e
	}
	var page RevocationPage
	if e = decodeSuccess(b, &page); e != nil {
		return e
	}
	if page.Epoch != "" && !regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`).MatchString(page.Epoch) {
		return refusal("accessone_unavailable")
	}
	if page.GeneratedAt.IsZero() || page.GeneratedAt.After(time.Now().Add(30*time.Second)) || time.Since(page.GeneratedAt) > 15*time.Second || page.Seq < cursor && !page.FullSnapshot {
		return refusal("accessone_unavailable")
	}
	last := int64(0)
	for _, entry := range page.Entries {
		if entry.Seq < 1 || entry.Seq <= last || entry.Seq > page.Seq || entry.ID == "" || entry.Kind != "jti" && entry.Kind != "agt" && entry.Kind != "usr" {
			return refusal("accessone_unavailable")
		}
		last = entry.Seq
	}
	// Bind freshness to the server snapshot, so replaying an old page cannot renew it.
	r.Apply(page, page.GeneratedAt)
	return nil
}

// RunRevocations polls immediately and every five seconds until cancellation.
// Failed polls never renew freshness. P1+ then fails closed after 15 seconds.
func (c *Client) RunRevocations(ctx context.Context, onError func(error)) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		if e := c.PollRevocations(ctx); e != nil && onError != nil {
			onError(e)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

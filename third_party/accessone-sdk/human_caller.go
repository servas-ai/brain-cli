// SPDX-License-Identifier: Apache-2.0
package accessone

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// HumanCallerTokenConfig is used by a human's CLI, never by a tool server.
// HumanToken is sent exclusively to the pinned AccessOne HTTPS origin; forward
// only the returned service-bound token to ServiceID. Do not persist it as an
// administrative credential or use this exchange for agents.
type HumanCallerTokenConfig struct {
	BaseURL, Tenant, ServiceID, HumanToken string
	HTTPClient                             *http.Client
}

type HumanCallerToken struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
	Subject     string `json:"subject"`
	Tenant      string `json:"tenant"`
}

// ExchangeHumanCallerToken creates no operation permission. The receiving PEP
// must check the caller live and authorize each operation through AccessOne.
// Redirects, implicit retries and alternate identity-provider fallbacks are disabled.
func ExchangeHumanCallerToken(ctx context.Context, cfg HumanCallerTokenConfig) (*HumanCallerToken, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(cfg.BaseURL, "\\ \r\n\t") || !regexp.MustCompile(`^tnt_[A-Za-z0-9._:-]+$`).MatchString(cfg.Tenant) || !regexp.MustCompile(`^svc_[0-7][0-9A-HJKMNP-TV-Z]{25}$`).MatchString(cfg.ServiceID) {
		return nil, refusal("invalid_args")
	}
	if cfg.HumanToken == "" || len(cfg.HumanToken) > 32768 || strings.ContainsAny(cfg.HumanToken, " \r\n\t") {
		return nil, refusal("auth_required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"service": cfg.ServiceID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(cfg.BaseURL, "/")+"/v1/auth/human/service-token", bytes.NewReader(body))
	if err != nil {
		return nil, refusal("invalid_args")
	}
	req.Header.Set("Authorization", "Bearer "+cfg.HumanToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	hc := http.Client{Timeout: 5 * time.Second}
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	}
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
	if resp.StatusCode == 401 {
		return nil, refusal("auth_required")
	}
	if resp.StatusCode == 403 {
		return nil, refusal("forbidden")
	}
	if resp.StatusCode != 200 {
		return nil, refusal("accessone_unavailable")
	}
	if _, err := StrictJSON(raw); err != nil {
		return nil, refusal("accessone_unavailable")
	}
	var result struct {
		HumanCallerToken
		Kind         string  `json:"kind"`
		TokenType    string  `json:"token_type"`
		RefreshToken *string `json:"refresh_token"`
		Agent        *string `json:"agent"`
	}
	if err := decodeSuccess(raw, &result); err != nil {
		return nil, err
	}
	if result.Tenant != cfg.Tenant || !callerUser.MatchString(result.Subject) || result.Kind != "human" || result.TokenType != "Bearer" || result.RefreshToken != nil || result.Agent != nil || result.ExpiresIn <= 0 || result.ExpiresIn > 300 || result.AccessToken == "" || len(result.AccessToken) > 32768 || strings.ContainsAny(result.AccessToken, " \r\n\t") {
		return nil, refusal("forbidden")
	}
	// This is a response-shape check, not JWT verification. The PEP always uses
	// CheckCaller for signature, exact service audience and live-session checks.
	parts := strings.Split(result.AccessToken, ".")
	if len(parts) != 3 {
		return nil, refusal("forbidden")
	}
	var h struct {
		Typ string `json:"typ"`
	}
	var c struct {
		Aud    string `json:"aud"`
		Tnt    string `json:"tnt"`
		Sub    string `json:"sub"`
		Target string `json:"target"`
	}
	decodePart := func(v string) ([]byte, error) {
		b, e := base64.RawURLEncoding.Strict().DecodeString(v)
		if e != nil {
			return nil, e
		}
		_, e = StrictJSON(b)
		return b, e
	}
	header, err := decodePart(parts[0])
	if err != nil {
		return nil, refusal("forbidden")
	}
	claims, err := decodePart(parts[1])
	if err != nil {
		return nil, refusal("forbidden")
	}
	if json.Unmarshal(header, &h) != nil || json.Unmarshal(claims, &c) != nil || h.Typ != "ao-human-caller+jwt" || c.Aud != cfg.ServiceID || c.Tnt != cfg.Tenant || c.Sub != result.Subject || c.Target != "service-caller" {
		return nil, refusal("forbidden")
	}
	return &result.HumanCallerToken, nil
}

// SPDX-License-Identifier: Apache-2.0
// Original servas.ai code.

// Package aoresource verifies AccessOne OAuth access tokens at a registered
// resource server (RFC 8707 resource indicators, RFC 9068 JWT profile).
//
// AccessOne issues these tokens when a human connects an OAuth client (for
// example ChatGPT) to a resource that a platform administrator registered
// with `synclogin resources add`. They are compact JWS, alg EdDSA (Ed25519),
// typ "at+jwt", signed with the key published at AccessOne's
// /.well-known/jwks.json. Verification is offline: exact issuer, exact
// audience (the resource URI), expiry and optional scope.
//
// A valid token proves who the human is (sub, tnt) and which OAuth client
// connected (client_id). It grants no AccessOne tool rights. Revocation is
// enforced by AccessOne at renewal: a revoked connection gets no new access
// token, so a stolen access token is usable for at most its 5-minute life.
package aoresource

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/servas-ai/accessone/sdk/go/aodigest"
	"github.com/servas-ai/accessone/sdk/go/aogrant"
)

// Typ is the JWT typ of AccessOne resource access tokens.
const Typ = "at+jwt"

// MaxLifetime is the longest exp-iat span accepted (AccessOne issues 5 min).
const MaxLifetime = 15 * time.Minute

// Claims are the verified claims of one resource access token.
type Claims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"` // usr_… the human
	Audience string `json:"aud"` // the resource URI
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	Tenant   string `json:"tnt"`
	// Connection is the ogr_… connection ID (the revocation unit).
	Connection string `json:"gid"`
	// Resource is the res_… ID of the registered resource.
	Resource string `json:"rid"`
	JTI      string `json:"jti"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// HasScope reports whether the token grants scope s.
func (c *Claims) HasScope(s string) bool {
	for _, x := range strings.Fields(c.Scope) {
		if x == s {
			return true
		}
	}
	return false
}

// Error is a verification failure. Respond with HTTP 401 and an RFC 6750
// WWW-Authenticate challenge (error="invalid_token") for every code except
// "accessone_unavailable" (JWKS could not be loaded: respond 503).
type Error struct{ Code, Msg string }

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func invalid(format string, a ...any) error {
	return &Error{Code: "invalid_token", Msg: fmt.Sprintf(format, a...)}
}

var (
	userRe   = regexp.MustCompile(`^usr_[A-Za-z0-9_-]+$`)
	tenantRe = regexp.MustCompile(`^tnt_[A-Za-z0-9_-]+$`)
	connRe   = regexp.MustCompile(`^ogr_[0-9A-HJKMNP-TV-Z]{26}$`)
)

// Verifier checks resource access tokens offline.
type Verifier struct {
	// Issuer is AccessOne's exact public origin, e.g. https://access.servas.ai.
	Issuer string
	// AcceptedIssuers are further exact iss values accepted besides Issuer
	// (dual acceptance while AccessOne's resource token issuer moves, e.g.
	// https://synclog.in next to https://access.servas.ai). Each entry must
	// match byte for byte; there is no prefix, case or trailing-slash
	// tolerance. Every AccessOne origin serves the same JWKS, so keys are still
	// loaded from Issuer. Empty: only Issuer.
	AcceptedIssuers []string
	// Resource is this server's exact registered resource URI (the audience).
	Resource string
	// Scope, when set, must be granted by the token.
	Scope  string
	Keys   *aogrant.KeyCache
	Leeway time.Duration // clock skew, default 30s
	Now    func() time.Time
}

// NewVerifier returns a verifier that loads AccessOne's JWKS from
// issuer + "/.well-known/jwks.json" with client (nil: a 10-second client).
func NewVerifier(issuer, resource, scope string, client *http.Client) *Verifier {
	return &Verifier{Issuer: issuer, Resource: resource, Scope: scope, Keys: &aogrant.KeyCache{Fetch: JWKSFetcher(client, strings.TrimRight(issuer, "/")+"/.well-known/jwks.json")}}
}

// JWKSFetcher fetches a JWKS document over HTTPS (or loopback HTTP in tests).
func JWKSFetcher(client *http.Client, url string) func(context.Context) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return func(ctx context.Context) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("JWKS HTTP %d", res.StatusCode)
		}
		return io.ReadAll(io.LimitReader(res.Body, 1<<20))
	}
}

// Verify checks a bearer token: closed EdDSA header with typ at+jwt, trusted
// kid, signature, exact iss (Issuer or an AcceptedIssuers entry) and aud,
// identity claims, iat/exp and scope.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	if v == nil || v.Issuer == "" || v.Resource == "" || v.Keys == nil {
		return nil, &Error{Code: "accessone_unavailable", Msg: "verifier is not configured"}
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	leeway := v.Leeway
	if leeway == 0 {
		leeway = 30 * time.Second
	}
	if len(token) > 8192 {
		return nil, invalid("token too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalid("malformed token")
	}
	dec := base64.RawURLEncoding.Strict()
	hb, err := dec.DecodeString(parts[0])
	if err != nil {
		return nil, invalid("malformed header")
	}
	if _, err = aodigest.StrictJSONDepth(hb, 4); err != nil {
		return nil, invalid("malformed header")
	}
	var h map[string]string
	if json.Unmarshal(hb, &h) != nil || len(h) != 3 || h["alg"] != "EdDSA" || h["typ"] != Typ || h["kid"] == "" {
		return nil, invalid("unexpected header")
	}
	key, err := v.Keys.Key(ctx, h["kid"])
	if err != nil {
		if aogrant.ErrCode(err) == aogrant.CodeUnavailable {
			return nil, &Error{Code: "accessone_unavailable", Msg: "JWKS unavailable"}
		}
		return nil, invalid("unknown signing key")
	}
	sig, err := dec.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, invalid("bad signature")
	}
	pb, err := dec.DecodeString(parts[1])
	if err != nil {
		return nil, invalid("malformed payload")
	}
	if _, err = aodigest.StrictJSONDepth(pb, 4); err != nil {
		return nil, invalid("malformed payload")
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(pb, &raw) != nil {
		return nil, invalid("malformed payload")
	}
	// RFC 9068: aud may be a string or an array; AccessOne sends exactly one.
	if a := raw["aud"]; len(a) > 0 && a[0] == '[' {
		var list []string
		if json.Unmarshal(a, &list) != nil || len(list) != 1 {
			return nil, invalid("audience must name exactly this resource")
		}
		raw["aud"], _ = json.Marshal(list[0])
		pb, _ = json.Marshal(raw)
	}
	var c Claims
	if err = json.Unmarshal(pb, &c); err != nil {
		return nil, invalid("malformed claims")
	}
	switch {
	case !v.issuerAccepted(c.Issuer):
		return nil, invalid("issuer mismatch")
	case c.Audience != v.Resource:
		return nil, invalid("audience mismatch")
	case !userRe.MatchString(c.Subject) || !tenantRe.MatchString(c.Tenant) || c.ClientID == "" || c.JTI == "" || !connRe.MatchString(c.Connection):
		return nil, invalid("missing identity claims")
	case c.IssuedAt <= 0 || c.Expires <= c.IssuedAt || time.Duration(c.Expires-c.IssuedAt)*time.Second > MaxLifetime:
		return nil, invalid("invalid lifetime")
	case now.Add(-leeway).Unix() >= c.Expires:
		return nil, invalid("token expired")
	case c.IssuedAt > now.Add(leeway).Unix():
		return nil, invalid("token issued in the future")
	case v.Scope != "" && !c.HasScope(v.Scope):
		return nil, &Error{Code: "insufficient_scope", Msg: "required scope " + v.Scope + " not granted"}
	}
	if _, present := raw["act"]; present {
		return nil, invalid("delegated tokens are not resource access tokens")
	}
	return &c, nil
}

// issuerAccepted reports whether iss is exactly Issuer or one of AcceptedIssuers.
func (v *Verifier) issuerAccepted(iss string) bool {
	if iss == "" {
		return false
	}
	if iss == v.Issuer {
		return true
	}
	for _, a := range v.AcceptedIssuers {
		if iss == a {
			return true
		}
	}
	return false
}

// Challenge writes the RFC 6750 / RFC 9728 response for a failed request.
// metadata is this server's protected-resource metadata URL.
func Challenge(w http.ResponseWriter, err error, metadata, scope string) {
	var e *Error
	if errors.As(err, &e) && e.Code == "accessone_unavailable" {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "authorization server unavailable", http.StatusServiceUnavailable)
		return
	}
	value := `Bearer resource_metadata="` + metadata + `"`
	if scope != "" {
		value += `, scope="` + scope + `"`
	}
	status := http.StatusUnauthorized
	if err != nil {
		code := "invalid_token"
		if errors.As(err, &e) && e.Code == "insufficient_scope" {
			code, status = "insufficient_scope", http.StatusForbidden
		}
		value = `Bearer error="` + code + `", ` + strings.TrimPrefix(value, "Bearer ")
	}
	w.Header().Set("WWW-Authenticate", value)
	http.Error(w, http.StatusText(status), status)
}

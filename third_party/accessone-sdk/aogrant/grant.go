// Package aogrant signs (AccessOne side) and verifies (tool SDK side) grant
// tokens: compact JWS, alg EdDSA (Ed25519), typ "ao-grant+jwt", kid -> JWKS.
//
// Based on servas-ai/accessone-spikes s3; compact JWS uses standard-library
// Ed25519 and exact closed JSON claim and header objects.
package aogrant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/servas-ai/accessone/sdk/go/aodigest"
)

const (
	Typ = "ao-grant+jwt"
	Alg = "EdDSA"
)

// AccessOne error codes used by the verifier (subset of the settled list).
const (
	CodeForbidden   = "forbidden"
	CodeExpired     = "grant_expired"
	CodeUsed        = "grant_used"
	CodeArgs        = "args_mismatch"
	CodeRevoked     = "revoked"
	CodeUnavailable = "accessone_unavailable"
)

type GrantError struct {
	Code string
	Msg  string
}

func (e *GrantError) Error() string { return e.Code + ": " + e.Msg }

func gerr(code, format string, a ...any) error {
	return &GrantError{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// ErrCode returns the AccessOne error code of err ("" if none).
func ErrCode(err error) string {
	var e *GrantError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

type Act struct {
	Sub string `json:"sub"`
}

// Claims of a grant token.
type Claims struct {
	Epoch     string `json:"epoch,omitempty"`
	Iss       string `json:"iss"`
	Aud       any    `json:"aud"` // must be a single string (svc_ id)
	Sub       string `json:"sub"` // usr_
	Act       *Act   `json:"act,omitempty"`
	Tnt       string `json:"tnt"`
	Cap       string `json:"cap"`
	Res       string `json:"res"`
	Digest    string `json:"digest"`
	Risk      string `json:"risk"`
	SingleUse *bool  `json:"single_use"`
	Iat       *int64 `json:"iat"`
	Exp       *int64 `json:"exp"`
	Jti       string `json:"jti"`
	// Tsk is set for operations inside a service-delegated task and on the
	// session-forming call that opened it. Upstreams use sub/act/tsk for their
	// own owner checks; the task itself is verified live by AccessOne.
	Tsk string `json:"tsk,omitempty"`
}

// Signer belongs only inside AccessOne. Never use public vector keys in production.
type Signer struct {
	Kid string
	Key ed25519.PrivateKey
}

func (s Signer) Sign(claims any) (string, error) {
	if s.Kid == "" || len(s.Key) != ed25519.PrivateKeySize {
		return "", errors.New("invalid signing key")
	}
	h, _ := json.Marshal(map[string]string{"alg": Alg, "typ": Typ, "kid": s.Kid})
	p, e := json.Marshal(claims)
	if e != nil {
		return "", e
	}
	if _, e = aodigest.StrictJSON(p); e != nil {
		return "", errors.New("invalid signing claims")
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.Key, []byte(input))), nil
}

// ---------------------------------------------------------------- JWKS

type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

func PublicJWK(kid string, pub ed25519.PublicKey) JWK {
	return JWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub), Kid: kid, Alg: Alg, Use: "sig"}
}

// ParseJWKS keeps only Ed25519 signing keys; everything else is ignored.
func ParseJWKS(b []byte) (map[string]ed25519.PublicKey, error) {
	var s JWKS
	if _, err := aodigest.StrictJSONDepth(b, 32); err != nil {
		return nil, errors.New("invalid JWKS JSON")
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	out := map[string]ed25519.PublicKey{}
	for _, k := range s.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" || (k.Alg != "" && k.Alg != Alg) || (k.Use != "" && k.Use != "sig") {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		if _, exists := out[k.Kid]; exists {
			return nil, errors.New("duplicate JWKS kid")
		}
		out[k.Kid] = ed25519.PublicKey(x)
	}
	return out, nil
}

// KeyCache holds the JWKS. Unknown kid -> one refetch, rate limited by
// MinRefetch (so random kids cannot hammer AccessOne). TTL forces a periodic
// refresh so retired keys disappear.
type KeyCache struct {
	Fetch      func(ctx context.Context) ([]byte, error)
	MinRefetch time.Duration // default 30s
	TTL        time.Duration // default 10m
	Now        func() time.Time

	mu          sync.Mutex
	keys        map[string]ed25519.PublicKey
	fetchedAt   time.Time
	lastRefetch time.Time
	Fetches     int
}

func (k *KeyCache) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

func (k *KeyCache) load(ctx context.Context) error {
	k.Fetches++
	if k.Fetch == nil {
		return errors.New("no JWKS fetch function")
	}
	b, err := k.Fetch(ctx)
	if err != nil {
		return err
	}
	keys, err := ParseJWKS(b)
	if err != nil {
		return err
	}
	k.keys, k.fetchedAt = keys, k.now()
	return nil
}

func (k *KeyCache) Key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ttl := k.TTL
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	minRefetch := k.MinRefetch
	if minRefetch == 0 {
		minRefetch = 30 * time.Second
	}
	if k.keys == nil || k.now().Sub(k.fetchedAt) > ttl {
		if err := k.load(ctx); err != nil {
			return nil, gerr(CodeUnavailable, "JWKS unavailable")
		}
	}
	if key, ok := k.keys[kid]; ok {
		return key, nil
	}
	if k.lastRefetch.IsZero() || k.now().Sub(k.lastRefetch) >= minRefetch {
		k.lastRefetch = k.now()
		_ = k.load(ctx) // failure: keep old keys, kid stays unknown
		if key, ok := k.keys[kid]; ok {
			return key, nil
		}
	}
	return nil, gerr(CodeForbidden, "unknown kid %q", kid)
}

// ---------------------------------------------------------------- revocations

// Revocations is the pulled revocation list (GET /v1/revocations?after=seq).
type Revocations struct {
	epoch     string
	epochs    map[string]bool
	epochAt   time.Time
	mu        sync.RWMutex
	jti       map[string]bool
	agt       map[string]bool
	usr       map[string]bool
	seq       int64
	fetchedAt time.Time
}

type RevocationEntry struct {
	Seq  int64  `json:"seq"`
	Kind string `json:"kind"` // jti | agt | usr
	ID   string `json:"id"`
}

type RevocationPage struct {
	Epoch        string            `json:"epoch,omitempty"`
	Seq          int64             `json:"next_seq"`
	FullSnapshot bool              `json:"full_snapshot"`
	GeneratedAt  time.Time         `json:"generated_at"`
	Entries      []RevocationEntry `json:"entries"`
}

func NewRevocations() *Revocations {
	return &Revocations{epochs: map[string]bool{}, jti: map[string]bool{}, agt: map[string]bool{}, usr: map[string]bool{}}
}

func (r *Revocations) Apply(p RevocationPage, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// An epoch can only move forward. Retain seen epochs so a reordered snapshot
	// cannot restore an old epoch, even if a caller supplies a newer arrival time.
	if p.Epoch != r.epoch {
		if r.epochs[p.Epoch] || !r.epochAt.IsZero() && !p.GeneratedAt.After(r.epochAt) {
			return
		}
		r.epochs[r.epoch] = true
		r.epoch = p.Epoch
		r.epochAt = p.GeneratedAt
	}
	// Revocation is irreversible for this client lifetime. A stale or concurrent
	// full snapshot must never remove an already known denial.
	for _, e := range p.Entries {
		switch e.Kind {
		case "jti":
			r.jti[e.ID] = true
		case "agt":
			r.agt[e.ID] = true
		case "usr":
			r.usr[e.ID] = true
		}
	}
	if p.Seq > r.seq {
		r.seq = p.Seq
	}
	if at.After(r.fetchedAt) {
		r.fetchedAt = at
	}
}

func (r *Revocations) check(c *Claims, now time.Time, maxStale time.Duration) error {
	if r == nil {
		if c.Epoch != "" {
			return gerr(CodeUnavailable, "recovery epoch unavailable")
		}
		if c.Risk != "P0" {
			return gerr(CodeUnavailable, "no revocation list")
		}
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if c.Epoch != "" && r.fetchedAt.IsZero() {
		return gerr(CodeUnavailable, "recovery epoch unavailable")
	}
	if c.Epoch != r.epoch {
		return gerr(CodeRevoked, "grant recovery epoch is no longer active")
	}
	if r.jti[c.Jti] || r.usr[c.Sub] || (c.Act != nil && r.agt[c.Act.Sub]) {
		return gerr(CodeRevoked, "grant %s revoked", c.Jti)
	}
	if now.Sub(r.fetchedAt) > maxStale && c.Risk != "P0" {
		return gerr(CodeUnavailable, "revocation list stale (%s old) for risk %s", now.Sub(r.fetchedAt).Round(time.Second), c.Risk)
	}
	return nil
}

// ---------------------------------------------------------------- verify

type Verifier struct {
	Issuer      string
	Audience    string        // own svc_ id
	Tenant      string        // expected tenant; tool clients always set this
	Leeway      time.Duration // clock skew, default 30s
	MaxStale    time.Duration // revocation list, default 15s
	Keys        *KeyCache
	Revocations *Revocations
	Now         func() time.Time
}

var (
	digestRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	riskRe    = regexp.MustCompile(`^P[0-4]$`)
	userRe    = regexp.MustCompile(`^usr_[A-Za-z0-9_-]+$`)
	tenantRe  = regexp.MustCompile(`^tnt_[A-Za-z0-9_-]+$`)
	grantRe   = regexp.MustCompile(`^grt_[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	agentRe   = regexp.MustCompile(`^agt_[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	taskRe    = regexp.MustCompile(`^tsk_[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	serviceRe = regexp.MustCompile(`^svc_[A-Za-z0-9_-]+$`)
	capRe     = regexp.MustCompile(`^[a-z][a-z0-9_.-]+@[1-9][0-9]*$`)
)

func prefixed(s, p string) bool { return len(s) > len(p) && s[:len(p)] == p }

// Verify checks token offline against the call that is about to run
// (raw JSON {capability, resource, args}). Order is part of the contract.
func (v *Verifier) Verify(ctx context.Context, token string, callJSON []byte) (*Claims, error) {
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	leeway, maxStale := v.Leeway, v.MaxStale
	if leeway == 0 {
		leeway = 30 * time.Second
	}
	if maxStale == 0 {
		maxStale = 15 * time.Second
	}

	// 1-3: closed protected header, trusted key selection, signature.
	if len(token) > 65536 {
		return nil, gerr(CodeForbidden, "token too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, gerr(CodeForbidden, "malformed token")
	}
	hb, e := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if e != nil {
		return nil, gerr(CodeForbidden, "invalid header")
	}
	hv, e := aodigest.StrictJSON(hb)
	if e != nil {
		return nil, gerr(CodeForbidden, "invalid header")
	}
	hm, ok := hv.(map[string]any)
	if !ok || len(hm) != 3 || hm["alg"] != Alg || hm["typ"] != Typ {
		return nil, gerr(CodeForbidden, "invalid protected header")
	}
	kid, ok := hm["kid"].(string)
	if !ok || kid == "" {
		return nil, gerr(CodeForbidden, "missing kid")
	}
	if v.Keys == nil {
		return nil, gerr(CodeUnavailable, "no key provider")
	}
	key, e := v.Keys.Key(ctx, kid)
	if e != nil {
		return nil, e
	}
	pb, e := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if e != nil {
		return nil, gerr(CodeForbidden, "invalid payload")
	}
	sig, e := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if e != nil || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, gerr(CodeForbidden, "invalid signature")
	}
	pv, e := aodigest.StrictJSON(pb)
	if e != nil {
		return nil, gerr(CodeForbidden, "invalid claims")
	}
	pm, ok := pv.(map[string]any)
	if !ok {
		return nil, gerr(CodeForbidden, "invalid claims")
	}
	required := []string{"iss", "aud", "sub", "tnt", "cap", "res", "digest", "risk", "single_use", "iat", "exp", "jti"}
	for _, name := range required {
		if _, ok := pm[name]; !ok {
			return nil, gerr(CodeForbidden, "missing claim")
		}
	}
	for name := range pm {
		allowed := name == "act" || name == "epoch" || name == "tsk"
		for _, known := range required {
			if name == known {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, gerr(CodeForbidden, "unknown claim")
		}
	}
	if epoch, ok := pm["epoch"]; ok {
		if value, ok := epoch.(string); !ok || !regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`).MatchString(value) {
			return nil, gerr(CodeForbidden, "invalid recovery epoch")
		}
	}
	if tsk, ok := pm["tsk"]; ok {
		if value, ok := tsk.(string); !ok || !taskRe.MatchString(value) {
			return nil, gerr(CodeForbidden, "invalid task")
		}
	}
	if act, ok := pm["act"]; ok {
		m, ok := act.(map[string]any)
		if !ok || len(m) != 1 {
			return nil, gerr(CodeForbidden, "invalid actor")
		}
	}
	// Decode normalized integers to reject fractional syntax hidden by float rounding.
	normalized, _ := json.Marshal(pv)
	var c Claims
	d := json.NewDecoder(bytes.NewReader(normalized))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return nil, gerr(CodeForbidden, "invalid claim types")
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return nil, gerr(CodeForbidden, "trailing claims")
	}

	// 4: claim shape
	aud, _ := c.Aud.(string)
	if c.Iss != v.Issuer || c.Iss == "" {
		return nil, gerr(CodeForbidden, "wrong issuer")
	}
	if aud != v.Audience || !serviceRe.MatchString(aud) {
		return nil, gerr(CodeForbidden, "grant is not for %s", v.Audience)
	}
	if !userRe.MatchString(c.Sub) || !tenantRe.MatchString(c.Tnt) || !grantRe.MatchString(c.Jti) ||
		(c.Act != nil && !agentRe.MatchString(c.Act.Sub)) || !capRe.MatchString(c.Cap) || c.Res == "" ||
		!digestRe.MatchString(c.Digest) || !riskRe.MatchString(c.Risk) ||
		c.SingleUse == nil || c.Iat == nil || c.Exp == nil {
		return nil, gerr(CodeForbidden, "malformed claims")
	}
	if v.Tenant != "" && c.Tnt != v.Tenant {
		return nil, gerr(CodeForbidden, "wrong tenant")
	}
	// 5: time
	if *c.Iat < 0 || *c.Exp < 0 || *c.Exp <= *c.Iat || time.Unix(*c.Iat, 0).After(now.Add(leeway)) {
		return nil, gerr(CodeForbidden, "issued in the future")
	}
	if now.After(time.Unix(*c.Exp, 0).Add(leeway)) {
		return nil, gerr(CodeExpired, "grant expired")
	}
	// 6: revocation
	if err := v.Revocations.check(&c, now, maxStale); err != nil {
		return nil, err
	}
	// 7: digest over what will really run
	p, err := aodigest.ParseJSON(callJSON)
	if err != nil {
		return nil, gerr(CodeArgs, "call not digestable: %v", err)
	}
	if p.Capability != c.Cap || p.Resource != c.Res || p.Digest != c.Digest {
		return nil, gerr(CodeArgs, "arguments differ from the approved ones")
	}
	return &c, nil
}

// Cursor returns the sequence of the last completely applied page.
func (r *Revocations) Cursor() int64 { r.mu.RLock(); defer r.mu.RUnlock(); return r.seq }

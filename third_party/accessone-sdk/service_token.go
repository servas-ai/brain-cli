// SPDX-License-Identifier: Apache-2.0
package accessone

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// ServiceTokenConfig pins one provisioned PEP credential. KeyFile must be a
// protected PKCS8 PEM Ed25519 private key, or supply Signer. Provision it on the PEP;
// register only its public JWK through the separate human administrator channel.
type ServiceTokenConfig struct {
	BaseURL, Tenant, ServiceID, KeyID, KeyFile string
	// Signer accepts an Ed25519 key held in memory or a protected keystore.
	// Exactly one of KeyFile and Signer must be set. Keystore adapters must honor
	// crypto.Signer semantics (pure Ed25519, crypto.Hash(0)); no fallback occurs.
	// KeyExpiresAt is the registered machine-key expiry (zero reports unknown).
	KeyExpiresAt time.Time
	KeyLogger    *slog.Logger
	Signer       crypto.Signer
	Generation   int64
	HTTPClient   *http.Client
}

// ServiceTokenProvider creates fresh single-use proofs and serializes renewal.
// It has no login, IdP or other credential fallback. The server checks its live
// generation on every request; caching never bypasses revocation checks.
type ServiceTokenProvider struct {
	base, tenant, service, kid string
	generation                 int64
	key                        crypto.Signer
	public                     ed25519.PublicKey
	http                       *http.Client
	gate                       chan struct{}
	token                      string
	expires                    time.Time
	now                        func() time.Time
	keyExpiry                  *KeyExpiryMonitor
}

var machineKeyID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func NewServiceTokenProvider(cfg ServiceTokenConfig) (*ServiceTokenProvider, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Host != strings.ToLower(u.Host) || u.Port() == "443" || strings.ContainsAny(cfg.BaseURL, "\\ \r\n\t") {
		return nil, errors.New("service tokens require a pinned canonical HTTPS origin")
	}
	if !regexp.MustCompile(`^tnt_[A-Za-z0-9_-]+$`).MatchString(cfg.Tenant) || !regexp.MustCompile(`^svc_[0-9A-HJKMNP-TV-Z]{26}$`).MatchString(cfg.ServiceID) || !machineKeyID.MatchString(cfg.KeyID) || cfg.Generation < 1 {
		return nil, errors.New("tenant, service, key ID and current credential generation are required")
	}
	if (cfg.KeyFile == "") == (cfg.Signer == nil) {
		return nil, errors.New("exactly one service KeyFile or Signer is required")
	}
	var key crypto.Signer = cfg.Signer
	if cfg.KeyFile != "" {
		key, err = loadServicePrivateKey(cfg.KeyFile)
		if err != nil {
			return nil, err
		}
	}
	if key == nil || (reflect.ValueOf(key).Kind() == reflect.Pointer && reflect.ValueOf(key).IsNil()) {
		return nil, errors.New("service signer must be Ed25519")
	}
	if private, ok := key.(ed25519.PrivateKey); ok && len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key")
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("service signer must be Ed25519")
	}
	// Copy an in-memory key so later mutation of the caller's slice cannot rotate it.
	if private, ok := key.(ed25519.PrivateKey); ok {
		key = append(ed25519.PrivateKey(nil), private...)
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &ServiceTokenProvider{base: cfg.BaseURL, tenant: cfg.Tenant, service: cfg.ServiceID, kid: cfg.KeyID, generation: cfg.Generation, key: key, public: append(ed25519.PublicKey(nil), pub...), http: &cp, gate: make(chan struct{}, 1), now: time.Now, keyExpiry: NewKeyExpiryMonitor(cfg.KeyExpiresAt, cfg.KeyLogger)}, nil
}

func loadServicePrivateKey(path string) (ed25519.PrivateKey, error) {
	bad := errors.New("service key must be a protected regular PKCS8 Ed25519 PEM file")
	expected, err := os.Stat(path)
	if err != nil || !expected.Mode().IsRegular() || expected.Size() > 16384 {
		return nil, bad
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(expected, info) || info.Size() > 16384 || !serviceKeyProtected(path, f, info) {
		return nil, bad
	}
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(raw) > 16384 {
		return nil, bad
	}
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, bad
	}
	defer func() {
		for i := range block.Bytes {
			block.Bytes[i] = 0
		}
	}()
	v, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, bad
	}
	key, ok := v.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, bad
	}
	return key, nil
}

// Token is suitable for Config.Token. Failed or lost responses are not retried.
// A later explicit call uses a fresh random proof ID, never the lost proof.
func (p *ServiceTokenProvider) Token(ctx context.Context) (string, error) {
	if p == nil {
		return "", refusal("auth_required")
	}
	p.KeyReadiness()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	select {
	case p.gate <- struct{}{}:
		defer func() { <-p.gate }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if p.token != "" && p.now().Before(p.expires.Add(-30*time.Second)) {
		return p.token, nil
	}
	p.token = ""
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	now := p.now().Unix()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", refusal("accessone_unavailable")
	}
	enc := base64.RawURLEncoding.EncodeToString
	head, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "ao-service-proof+jwt", "kid": p.kid, "jwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": enc(p.public), "kid": p.kid}})
	claims, _ := json.Marshal(map[string]any{"iss": p.service, "sub": p.service, "tnt": p.tenant, "generation": p.generation, "aud": p.base + "/v1/auth/service-token", "iat": now, "exp": now + 60, "jti": enc(nonce)})
	unsigned := enc(head) + "." + enc(claims)
	signature, err := p.key.Sign(rand.Reader, []byte(unsigned), crypto.Hash(0))
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(p.public, []byte(unsigned), signature) {
		return "", refusal("accessone_unavailable")
	}
	proof := unsigned + "." + enc(signature)
	body, _ := json.Marshal(map[string]string{"proof": proof})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base+"/v1/auth/service-token", bytes.NewReader(body))
	if err != nil {
		return "", refusal("accessone_unavailable")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return "", refusal("accessone_unavailable")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return "", refusal("accessone_unavailable")
	}
	if _, err = StrictJSON(raw); err != nil {
		return "", refusal("accessone_unavailable")
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			return "", refusal("auth_required")
		}
		if resp.StatusCode == http.StatusForbidden {
			return "", refusal("forbidden")
		}
		return "", refusal("accessone_unavailable")
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if decodeSuccess(raw, &out) != nil || out.TokenType != "Bearer" || out.ExpiresIn != 300 || out.AccessToken == "" || len(out.AccessToken) > 32768 || strings.ContainsAny(out.AccessToken, " \r\n\t") {
		return "", refusal("accessone_unavailable")
	}
	// The HTTPS response is authenticated by the pinned origin. Token claims are
	// validated by the PDP, including its signing key, live epoch and generation.
	parts := strings.Split(out.AccessToken, ".")
	if len(parts) != 3 {
		return "", refusal("accessone_unavailable")
	}
	h, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return "", refusal("accessone_unavailable")
	}
	var header struct {
		Typ string `json:"typ"`
	}
	if _, err = StrictJSON(h); err != nil || json.Unmarshal(h, &header) != nil || header.Typ != "ao-service+jwt" {
		return "", refusal("accessone_unavailable")
	}
	p.token = out.AccessToken
	// Start the lifetime before network dispatch; response latency never extends it.
	p.expires = time.Unix(now, 0).Add(time.Duration(out.ExpiresIn) * time.Second)
	if !p.now().Before(p.expires.Add(-30 * time.Second)) {
		p.token = ""
		return "", refusal("accessone_unavailable")
	}
	return p.token, nil
}

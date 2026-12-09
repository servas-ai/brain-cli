package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	accessone "github.com/servas-ai/accessone/sdk/go"
)

// SyncLogin is the default login for Forge access. brain never runs a device
// flow, never talks to ZITADEL and stores no SyncLogin credential of its own:
//
//   - Agents: `synclogin login` once, then `synclogin sdk run -- brain ...`.
//     SyncLogin hands a refreshed short-lived agent token in ACCESSONE_TOKEN_FILE.
//   - Humans: `synclogin login --human` in their own terminal and
//     ACCESSONE_HUMAN_TOKEN_FILE. brain exchanges that session for a
//     five-minute caller token bound to the brain service; only the derived
//     token reaches the Forge adapter.
//
// The Forge-side SyncLogin adapter (package adapter, cmd/brain-adapter) checks
// every request with SyncLogin. The direct ZITADEL OIDC client remains only
// behind BRAIN_LEGACY_ZITADEL=1.

const syncLoginProfileFile = "synclogin.json"

type syncLoginProfile struct {
	ForgeURL    string `json:"forge_url"`
	Service     string `json:"service"`
	AccessOne   string `json:"accessone_url"`
	Tenant      string `json:"tenant,omitempty"`
	ConfiguredV int    `json:"v"`
}

var (
	syncLoginServiceID = regexp.MustCompile(`^svc_[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	syncLoginTenantID  = regexp.MustCompile(`^tnt_[A-Za-z0-9._:-]+$`)
	// access.servas.ai and api.synclog.in are the same SyncLogin API server;
	// synclog.in is the sign-in website and never receives a credential.
	syncLoginAPIHosts = map[string]bool{"https://api.synclog.in": true, "https://access.servas.ai": true}
	syncLoginTestAPI  = false
)

func legacyZitadelEnabled() bool { return os.Getenv("BRAIN_LEGACY_ZITADEL") == "1" }

var errLegacyDisabled = errors.New("direct Zitadel login is disabled; configure SyncLogin: brain auth configure --url <forge> --service svc_... (legacy only with BRAIN_LEGACY_ZITADEL=1)")

func validateSyncLoginProfile(p syncLoginProfile) error {
	if forge, err := oidcHTTPS(p.ForgeURL); err != nil || forge.Path != "" || forge.RawPath != "" {
		return errors.New("invalid Forge URL")
	}
	if !syncLoginServiceID.MatchString(p.Service) {
		return errors.New("SyncLogin service ID must be the full svc_ ID of the registered brain service")
	}
	if !syncLoginAPIHosts[p.AccessOne] && !syncLoginTestAPI {
		return errors.New("SyncLogin API must be https://api.synclog.in or https://access.servas.ai")
	}
	if p.Tenant != "" && !syncLoginTenantID.MatchString(p.Tenant) {
		return errors.New("invalid SyncLogin tenant ID")
	}
	return nil
}

func savedSyncLoginProfile() (syncLoginProfile, error) {
	var p syncLoginProfile
	err := readAuthFile(syncLoginProfileFile, &p)
	if err == nil {
		err = validateSyncLoginProfile(p)
	}
	return p, err
}

func syncLoginConfigured() bool {
	d, err := authDir()
	return err == nil && isFile(filepath.Join(d, syncLoginProfileFile))
}

func configureSyncLogin(forge, service, api, tenant string) error {
	if api == "" {
		api = "https://api.synclog.in"
	}
	p := syncLoginProfile{ForgeURL: strings.TrimRight(forge, "/"), Service: service, AccessOne: strings.TrimRight(api, "/"), Tenant: tenant, ConfiguredV: 1}
	if err := validateSyncLoginProfile(p); err != nil {
		return err
	}
	return writeAuthFile(syncLoginProfileFile, p)
}

// readPrivateToken reads a token or session file that SyncLogin wrote for this
// OS user. Symlinks, non-regular and group/world-readable files are refused.
func readPrivateToken(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("SyncLogin token file path must be absolute")
	}
	ls, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("SyncLogin token file is missing")
	}
	if !ls.Mode().IsRegular() || !authPrivateMode(ls) || !authOwnedByMe(ls) {
		return nil, errors.New("unsafe SyncLogin token file (expected regular 0600 file owned by you)")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read SyncLogin token file")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil || len(b) > 64<<10 {
		return nil, errors.New("invalid SyncLogin token file")
	}
	return b, nil
}

// tokenHasAudience reports whether the (unverified) JWT payload names service
// in aud. The Forge adapter verifies the token; this only keeps brain from
// handing a token meant for other services to the Forge origin.
func tokenHasAudience(token, service string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[1]) > 16384 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var c struct {
		Aud json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return false
	}
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		return one == service
	}
	var many []string
	if json.Unmarshal(c.Aud, &many) != nil {
		return false
	}
	for _, a := range many {
		if a == service {
			return true
		}
	}
	return false
}

func validBearer(t string) bool {
	return t != "" && len(t) <= 32768 && !strings.ContainsAny(t, " \t\r\n\"\\")
}

// humanSession accepts SyncLogin's managed human session JSON or a raw token.
func humanSession(b []byte) (token, tenant string, expires time.Time, err error) {
	s := strings.TrimSpace(string(b))
	if strings.HasPrefix(s, "{") {
		var v struct {
			AccessToken string    `json:"access_token"`
			Tenant      string    `json:"tenant"`
			ExpiresAt   time.Time `json:"expires_at"`
		}
		if json.Unmarshal([]byte(s), &v) != nil || !validBearer(v.AccessToken) {
			return "", "", time.Time{}, errors.New("invalid SyncLogin human session")
		}
		return v.AccessToken, v.Tenant, v.ExpiresAt, nil
	}
	if !validBearer(s) {
		return "", "", time.Time{}, errors.New("invalid SyncLogin human token")
	}
	return s, "", time.Time{}, nil
}

var exchangeHumanCaller = accessone.ExchangeHumanCallerToken

// syncLoginAccess returns the bearer token for the Forge adapter.
func syncLoginAccess(p syncLoginProfile) (string, error) {
	if f := os.Getenv("ACCESSONE_TOKEN_FILE"); f != "" {
		b, err := readPrivateToken(f)
		if err != nil {
			return "", err
		}
		t := strings.TrimSpace(string(b))
		if !validBearer(t) {
			return "", errors.New("invalid SyncLogin agent token")
		}
		if !tokenHasAudience(t, p.Service) {
			return "", errors.New("the SyncLogin agent token is not issued for the brain service " + p.Service + "; nothing was sent (is the service registered and active? restart `synclogin sdk run`)")
		}
		return t, nil
	}
	if f := os.Getenv("ACCESSONE_HUMAN_TOKEN_FILE"); f != "" {
		b, err := readPrivateToken(f)
		if err != nil {
			return "", err
		}
		human, tenant, expires, err := humanSession(b)
		if err != nil {
			return "", err
		}
		if !expires.IsZero() && time.Until(expires) < 30*time.Second {
			return "", errors.New("SyncLogin human session expired; refresh it in your own terminal (synclogin requests) or run synclogin login --human")
		}
		if p.Tenant != "" {
			tenant = p.Tenant
		}
		if v := os.Getenv("ACCESSONE_TENANT"); v != "" {
			tenant = v
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		ct, err := exchangeHumanCaller(ctx, accessone.HumanCallerTokenConfig{BaseURL: p.AccessOne, Tenant: tenant, ServiceID: p.Service, HumanToken: human})
		if err != nil {
			return "", errors.New("SyncLogin refused the brain caller token (" + accessone.ErrCode(err) + ")")
		}
		if !validBearer(ct.AccessToken) {
			return "", errors.New("invalid SyncLogin caller token")
		}
		return ct.AccessToken, nil
	}
	return "", errors.New("no SyncLogin session: agents run `synclogin login` once and then `synclogin sdk run -- brain ...`; humans run `synclogin login --human` in their own terminal and export ACCESSONE_HUMAN_TOKEN_FILE")
}

func syncLoginForgeMatches(p syncLoginProfile, forge string) error {
	if forge != p.ForgeURL {
		return errors.New("Forge origin does not match the configured SyncLogin profile")
	}
	if _, err := url.Parse(forge); err != nil {
		return errors.New("invalid Forge URL")
	}
	return nil
}

const syncLoginGuide = `SyncLogin login for brain

brain never asks for a password and keeps no credential of its own.
Agent:  synclogin login            (the human confirms the link once)
        synclogin sdk run -- brain sync
        synclogin sdk run -- brain git -- push origin proposal/<agt_ID>/<name>
Human:  synclogin login --human    (only in your own terminal)
        export ACCESSONE_HUMAN_TOKEN_FILE="$HOME/.config/synclogin/human-token"
        brain sync
Proposal branches live under proposal/<your ID>/ (agents: agt_ from
synclogin whoami, humans: usr_); other branches are refused.
Every Forge request is checked by SyncLogin (brain.cells.list@1,
brain.repo.read@1, brain.repo.write@1, brain.proposal.create@1). Writes may
answer approval_required: show the human command, wait, then retry the same
command. Decisions: synclogin audit, synclogin explain dec_...
`

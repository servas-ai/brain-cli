// SPDX-License-Identifier: Apache-2.0
package accessone

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// KeyReadiness is safe for public readiness details: no key IDs, subjects,
// credential paths or key material. Expiry is diagnostic; authorization remains
// enforced by AccessOne's live credential checks.
type KeyReadiness struct {
	Status    string `json:"status"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// KeyExpiryMonitor reports a configured credential's expiry, including unknown
// metadata. Use the actual registered expiry, never a token's expiry. PEM has no
// expiry metadata; zero means unknown, not unlimited validity.
type KeyExpiryMonitor struct {
	expires   time.Time
	log       *slog.Logger
	now       func() time.Time
	mu        sync.Mutex
	lastState string
	lastLog   time.Time
}

func NewKeyExpiryMonitor(expires time.Time, logger *slog.Logger) *KeyExpiryMonitor {
	if logger == nil {
		logger = slog.Default()
	}
	return &KeyExpiryMonitor{expires: expires, log: logger, now: time.Now}
}

// Readiness evaluates the clock on every call, without network or secret reads.
// Warnings log on state change and at most once per 24 hours within a state.
func (m *KeyExpiryMonitor) Readiness() KeyReadiness {
	now := m.now()
	out := KeyReadiness{Status: "unknown"}
	if !m.expires.IsZero() {
		out.ExpiresAt = m.expires.UTC().Format(time.RFC3339)
		out.Status = "ok"
		if !now.Before(m.expires) {
			out.Status = "expired"
		} else if m.expires.Sub(now) <= 30*24*time.Hour {
			out.Status = "expiring"
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if out.Status != "ok" && (out.Status != m.lastState || now.Sub(m.lastLog) >= 24*time.Hour) {
		m.log.Warn("machine key expiry warning", "status", out.Status, "expires_at", out.ExpiresAt)
		m.lastLog = now
	}
	m.lastState = out.Status
	return out
}

// Run checks immediately and hourly, even on an idle PEP. Start it with the
// server's lifecycle context; cancellation stops its timer and goroutine.
func (m *KeyExpiryMonitor) Run(ctx context.Context) {
	m.Readiness()
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			m.Readiness()
		}
	}
}

// KeyReadiness exposes machine-key metadata for a PEP's /readyz details.
func (p *ServiceTokenProvider) KeyReadiness() KeyReadiness { return p.keyExpiry.Readiness() }

// RunKeyMonitor logs expiry warnings independently of traffic. Start once with
// the server's lifecycle context, alongside publishing KeyReadiness in /readyz.
func (p *ServiceTokenProvider) RunKeyMonitor(ctx context.Context) { p.keyExpiry.Run(ctx) }

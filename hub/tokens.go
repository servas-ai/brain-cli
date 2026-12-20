package hub

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

// ConnectTTL is the lifetime of a connect link and of a pending repo choice.
const ConnectTTL = 15 * time.Minute

// connectToken binds a one-time link to one person.
type connectToken struct {
	Tenant, Sub string
	Expires     time.Time
}

// tokenStore keeps one-time tokens in memory (the hub runs one replica).
type tokenStore[T any] struct {
	mu  sync.Mutex
	m   map[string]entry[T]
	now func() time.Time
	max int
}

type entry[T any] struct {
	v   T
	exp time.Time
}

func newTokenStore[T any](now func() time.Time) *tokenStore[T] {
	return &tokenStore[T]{m: map[string]entry[T]{}, now: now, max: 20000}
}

func randToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// put stores v under a fresh random token.
func (s *tokenStore[T]) put(v T) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, e := range s.m {
		if !now.Before(e.exp) {
			delete(s.m, k)
		}
	}
	if len(s.m) >= s.max { // flood guard: drop everything rather than grow
		s.m = map[string]entry[T]{}
	}
	t := randToken()
	s.m[t] = entry[T]{v: v, exp: now.Add(ConnectTTL)}
	return t
}

// peek returns the value without consuming it.
func (s *tokenStore[T]) peek(t string) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[t]
	if !ok || !s.now().Before(e.exp) {
		delete(s.m, t)
		var z T
		return z, false
	}
	return e.v, true
}

// take returns the value and removes it (single use).
func (s *tokenStore[T]) take(t string) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[t]
	delete(s.m, t)
	if !ok || !s.now().Before(e.exp) {
		var z T
		return z, false
	}
	return e.v, true
}

// drop removes a token (used when a newer link replaces it).
func (s *tokenStore[T]) drop(t string) {
	s.mu.Lock()
	delete(s.m, t)
	s.mu.Unlock()
}

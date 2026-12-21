package hub

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// ErrNotRegistered means the person has no Brain connected.
var ErrNotRegistered = errors.New("not registered")

// Registration is what the hub knows about one connected person. It lives in
// the Secret brain-reg-<id> (the refresh token is a credential).
type Registration struct {
	ID             string
	Sub, Tenant    string
	InstallationID int64
	GitHubLogin    string
	GitHubUserID   int64
	MainRepo       string // owner/name
	// Repos are the repositories (owner/name) the person may use: those of the
	// installation where they have push access. The installation token is
	// restricted to them. Empty only for legacy registrations.
	Repos        []string
	CreatedAt    time.Time
	RefreshToken string
}

// Store keeps registrations in Kubernetes Secrets.
type Store struct {
	cs  kubernetes.Interface
	ns  string
	ttl time.Duration
	now func() time.Time

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	reg *Registration // nil = known absent
	at  time.Time
}

// NewStore returns a store in namespace ns.
func NewStore(cs kubernetes.Interface, ns string) *Store {
	return &Store{cs: cs, ns: ns, ttl: 30 * time.Second, now: time.Now, cache: map[string]cached{}}
}

func regName(id string) string { return "brain-reg-" + id }

// Save creates or replaces the registration.
func (s *Store) Save(ctx context.Context, r *Registration) error {
	if r.ID == "" {
		r.ID = PersonID(r.Tenant, r.Sub)
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: regName(r.ID), Namespace: s.ns, Labels: map[string]string{
			"app.kubernetes.io/name": "brain-reg", "app.kubernetes.io/part-of": "brain", "brain.servas.ai/id": r.ID}},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"sub": []byte(r.Sub), "tnt": []byte(r.Tenant),
			"installation_id": []byte(strconv.FormatInt(r.InstallationID, 10)),
			"github_login":    []byte(r.GitHubLogin),
			"github_user_id":  []byte(strconv.FormatInt(r.GitHubUserID, 10)),
			"main_repo":       []byte(r.MainRepo),
			"created_at":      []byte(r.CreatedAt.UTC().Format(time.RFC3339)),
			"refresh_token":   []byte(r.RefreshToken),
		},
	}
	if len(r.Repos) > 0 {
		sec.Data["repos"] = []byte(strings.Join(r.Repos, "\n"))
	}
	_, err := s.cs.CoreV1().Secrets(s.ns).Create(ctx, sec, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		_, err = s.cs.CoreV1().Secrets(s.ns).Update(ctx, sec, metav1.UpdateOptions{})
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cache[r.ID] = cached{reg: r, at: s.now()}
	s.mu.Unlock()
	return nil
}

func fromSecret(sec *corev1.Secret) (*Registration, error) {
	d := func(k string) string { return string(sec.Data[k]) }
	inst, err1 := strconv.ParseInt(d("installation_id"), 10, 64)
	uid, _ := strconv.ParseInt(d("github_user_id"), 10, 64)
	created, _ := time.Parse(time.RFC3339, d("created_at"))
	if err1 != nil || d("sub") == "" || d("tnt") == "" || d("main_repo") == "" {
		return nil, errors.New("malformed registration " + sec.Name)
	}
	var repos []string
	for _, l := range strings.Split(d("repos"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			repos = append(repos, l)
		}
	}
	return &Registration{ID: PersonID(d("tnt"), d("sub")), Sub: d("sub"), Tenant: d("tnt"), InstallationID: inst,
		GitHubLogin: d("github_login"), GitHubUserID: uid, MainRepo: d("main_repo"), Repos: repos, CreatedAt: created, RefreshToken: d("refresh_token")}, nil
}

// GetByID returns the registration or ErrNotRegistered.
func (s *Store) GetByID(ctx context.Context, id string) (*Registration, error) {
	if !idRe.MatchString(id) {
		return nil, ErrNotRegistered
	}
	s.mu.Lock()
	c, ok := s.cache[id]
	s.mu.Unlock()
	if ok && s.now().Sub(c.at) < s.ttl {
		if c.reg == nil {
			return nil, ErrNotRegistered
		}
		return c.reg, nil
	}
	sec, err := s.cs.CoreV1().Secrets(s.ns).Get(ctx, regName(id), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		s.mu.Lock()
		s.cache[id] = cached{at: s.now()}
		s.mu.Unlock()
		return nil, ErrNotRegistered
	}
	if err != nil {
		return nil, err
	}
	r, err := fromSecret(sec)
	if err != nil {
		return nil, err
	}
	if r.ID != id {
		return nil, errors.New("registration " + id + " does not match its content")
	}
	s.mu.Lock()
	s.cache[id] = cached{reg: r, at: s.now()}
	s.mu.Unlock()
	return r, nil
}

// Get looks a person up by tenant and subject.
func (s *Store) Get(ctx context.Context, tnt, sub string) (*Registration, error) {
	r, err := s.GetByID(ctx, PersonID(tnt, sub))
	if err != nil {
		return nil, err
	}
	if r.Sub != sub || r.Tenant != tnt {
		return nil, ErrNotRegistered
	}
	return r, nil
}

// List returns every registration.
func (s *Store) List(ctx context.Context) ([]*Registration, error) {
	l, err := s.cs.CoreV1().Secrets(s.ns).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=brain-reg"})
	if err != nil {
		return nil, err
	}
	var out []*Registration
	for i := range l.Items {
		if r, err := fromSecret(&l.Items[i]); err == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

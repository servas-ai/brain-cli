package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
)

// ErrNotReady means the person's pod did not become ready in time.
var ErrNotReady = errors.New("pod not ready")

const specHashAnnotation = "brain.servas.ai/spec-hash"

// Starter makes sure the per-person Secret, Deployment and Service exist.
type Starter struct {
	cs             kubernetes.Interface
	ns             string
	image          string
	hubInternalURL string
	ReadyTimeout   time.Duration
	Poll           time.Duration

	mu       sync.Mutex
	readyAt  map[string]time.Time
	readyTTL time.Duration
}

// NewStarter returns a starter for namespace ns.
func NewStarter(cs kubernetes.Interface, ns, image, hubInternalURL string) *Starter {
	return &Starter{cs: cs, ns: ns, image: image, hubInternalURL: hubInternalURL,
		ReadyTimeout: 25 * time.Second, Poll: 500 * time.Millisecond, readyAt: map[string]time.Time{}, readyTTL: 10 * time.Second}
}

func podName(id string) string { return "brain-u-" + id }

// tiniPath is PID 1 of both pod containers. Without an init, an orphaned
// child (a detached git process, a backgrounded command in the sandbox) is
// re-parented to brain-pod or brain-sandbox, which never reap it; the zombies
// count against RLIMIT_NPROC of the pod's UID until nothing can fork.
const tiniPath = "/usr/bin/tini"

// personUID is the UID (and GID) a person's pod runs as. Every person gets an
// own UID because the kernel counts per-UID limits such as the sandbox's
// RLIMIT_NPROC across the whole node when pods share the host user namespace.
// With the shared distroless UID 65532 every other "nonroot" workload on the
// node counted against the sandbox limit, and commands failed with
// "Cannot fork". The range stays far above image and system UIDs and below
// the Kubernetes maximum of 2^31-1.
func personUID(id string) int64 {
	h := sha256.Sum256([]byte("brain-pod-uid:" + id))
	return personUIDBase + int64(binary.BigEndian.Uint32(h[:4])%personUIDSpan)
}

const (
	personUIDBase = 1_500_000_000
	personUIDSpan = 500_000_000
)

func labels(id string) map[string]string {
	return map[string]string{"app.kubernetes.io/name": "brain-pod", "app.kubernetes.io/part-of": "brain", "brain.servas.ai/id": id}
}

// PodSecret returns the shared secret between hub and pod, or
// ErrNotRegistered if the Secret does not exist.
func (s *Starter) PodSecret(ctx context.Context, id string) (string, error) {
	if !idRe.MatchString(id) {
		return "", ErrNotRegistered
	}
	sec, err := s.cs.CoreV1().Secrets(s.ns).Get(ctx, podName(id), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", ErrNotRegistered
	}
	if err != nil {
		return "", err
	}
	v := string(sec.Data["pod-secret"])
	if v == "" {
		return "", errors.New("pod secret is empty")
	}
	return v, nil
}

// Ensure creates what is missing and updates the Deployment if its spec drifted.
func (s *Starter) Ensure(ctx context.Context, r *Registration) error {
	id := r.ID
	// Secret (created once, never rotated here).
	if _, err := s.cs.CoreV1().Secrets(s.ns).Get(ctx, podName(id), metav1.GetOptions{}); apierrors.IsNotFound(err) {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: podName(id), Namespace: s.ns, Labels: labels(id)},
			Type: corev1.SecretTypeOpaque, Data: map[string][]byte{"pod-secret": []byte(hex.EncodeToString(raw))}}
		if _, err := s.cs.CoreV1().Secrets(s.ns).Create(ctx, sec, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
	} else if err != nil {
		return err
	}
	// Deployment.
	want := s.deployment(r)
	cur, err := s.cs.AppsV1().Deployments(s.ns).Get(ctx, podName(id), metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if _, err := s.cs.AppsV1().Deployments(s.ns).Create(ctx, want, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
	case err != nil:
		return err
	case cur.Annotations[specHashAnnotation] != want.Annotations[specHashAnnotation]:
		want.ResourceVersion = cur.ResourceVersion
		if _, err := s.cs.AppsV1().Deployments(s.ns).Update(ctx, want, metav1.UpdateOptions{}); err != nil {
			return err
		}
		s.forget(id)
	}
	// Service.
	if _, err := s.cs.CoreV1().Services(s.ns).Get(ctx, podName(id), metav1.GetOptions{}); apierrors.IsNotFound(err) {
		svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: podName(id), Namespace: s.ns, Labels: labels(id)},
			Spec: corev1.ServiceSpec{Selector: labels(id), Ports: []corev1.ServicePort{{Name: "mcp", Port: 8080, TargetPort: intstr.FromInt32(8080)}}}}
		if _, err := s.cs.CoreV1().Services(s.ns).Create(ctx, svc, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
	} else if err != nil {
		return err
	}
	return nil
}

// EnsureAll ensures every registration and returns the errors by id.
func (s *Starter) EnsureAll(ctx context.Context, regs []*Registration) map[string]error {
	errs := map[string]error{}
	for _, r := range regs {
		if err := s.Ensure(ctx, r); err != nil {
			errs[r.ID] = err
		}
	}
	return errs
}

func (s *Starter) forget(id string) {
	s.mu.Lock()
	delete(s.readyAt, id)
	s.mu.Unlock()
}

// WaitReady blocks until the Deployment has a ready pod, at most ReadyTimeout.
func (s *Starter) WaitReady(ctx context.Context, id string) error {
	s.mu.Lock()
	t, ok := s.readyAt[id]
	s.mu.Unlock()
	if ok && time.Since(t) < s.readyTTL {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.ReadyTimeout)
	defer cancel()
	for {
		d, err := s.cs.AppsV1().Deployments(s.ns).Get(ctx, podName(id), metav1.GetOptions{})
		if err == nil && d.Status.ReadyReplicas >= 1 && d.Status.ObservedGeneration >= d.Generation {
			s.mu.Lock()
			s.readyAt[id] = time.Now()
			s.mu.Unlock()
			return nil
		}
		select {
		case <-ctx.Done():
			return ErrNotReady
		case <-time.After(s.Poll):
		}
	}
}

func (s *Starter) deployment(r *Registration) *appsv1.Deployment {
	id := r.ID
	one := int32(1)
	f, t := false, true
	user := personUID(id)
	res := corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("20m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
		Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1"), corev1.ResourceMemory: resource.MustParse("512Mi")},
	}
	sc := func() *corev1.SecurityContext {
		return &corev1.SecurityContext{AllowPrivilegeEscalation: &f, ReadOnlyRootFilesystem: &t, RunAsNonRoot: &t,
			Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}, SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}}
	}
	limit := func(q string) *resource.Quantity { v := resource.MustParse(q); return &v }
	env := []corev1.EnvVar{
		{Name: "BRAIN_ID", Value: id},
		{Name: "BRAIN_POD_SECRET", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: podName(id)}, Key: "pod-secret"}}},
		{Name: "BRAIN_HUB_INTERNAL", Value: s.hubInternalURL},
		{Name: "BRAIN_MAIN_REPO", Value: r.MainRepo},
		{Name: "BRAIN_GITHUB_LOGIN", Value: r.GitHubLogin},
		{Name: "BRAIN_ROOT", Value: "/brain"},
		{Name: "BRAIN_SANDBOX_SOCKET", Value: "/run/brain/sandbox.sock"},
		{Name: "BRAIN_REFRESH", Value: "60s"},
		{Name: "HOME", Value: "/tmp"},
	}
	brain := corev1.Container{
		Name: "brain", Image: s.image, Command: []string{tiniPath, "--", "/usr/local/bin/brain-pod"}, Env: env, Resources: res, SecurityContext: sc(),
		Ports:          []corev1.ContainerPort{{Name: "mcp", ContainerPort: 8080}},
		ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/readyz", Port: intstr.FromInt32(8080)}}, TimeoutSeconds: 3, PeriodSeconds: 3, FailureThreshold: 3},
		LivenessProbe:  &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/healthz", Port: intstr.FromInt32(8080)}}, TimeoutSeconds: 3, PeriodSeconds: 20, InitialDelaySeconds: 10, FailureThreshold: 3},
		StartupProbe:   &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/healthz", Port: intstr.FromInt32(8080)}}, TimeoutSeconds: 3, PeriodSeconds: 2, FailureThreshold: 30},
		VolumeMounts:   []corev1.VolumeMount{{Name: "brain", MountPath: "/brain"}, {Name: "run", MountPath: "/run/brain"}, {Name: "tmp", MountPath: "/tmp"}},
	}
	sandbox := corev1.Container{
		Name: "sandbox", Image: s.image, Command: []string{tiniPath, "--", "/usr/local/bin/brain-sandbox"}, Args: []string{"serve"}, Resources: res, SecurityContext: sc(),
		Env:          []corev1.EnvVar{{Name: "BRAIN_ROOT", Value: "/brain"}, {Name: "BRAIN_SANDBOX_SOCKET", Value: "/run/brain/sandbox.sock"}},
		VolumeMounts: []corev1.VolumeMount{{Name: "brain", MountPath: "/brain", ReadOnly: true}, {Name: "run", MountPath: "/run/brain"}, {Name: "tmp", MountPath: "/tmp"}},
	}
	spec := corev1.PodSpec{
		AutomountServiceAccountToken: &f,
		ImagePullSecrets:             []corev1.LocalObjectReference{{Name: "regcred"}}, // Harbor project brain is private
		EnableServiceLinks:           &f,
		SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: &t, RunAsUser: &user, RunAsGroup: &user, FSGroup: &user,
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
		Containers: []corev1.Container{brain, sandbox},
		Volumes: []corev1.Volume{
			{Name: "brain", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: limit("4Gi")}}},
			{Name: "run", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: limit("16Mi")}}},
			{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: limit("256Mi")}}},
		},
	}
	sj, _ := json.Marshal(spec)
	h := sha256.Sum256(sj)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: podName(id), Namespace: s.ns, Labels: labels(id),
			Annotations: map[string]string{specHashAnnotation: hex.EncodeToString(h[:8])}},
		Spec: appsv1.DeploymentSpec{
			Replicas: &one, Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
			Selector: &metav1.LabelSelector{MatchLabels: labels(id)},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels(id)}, Spec: spec},
		},
	}
}

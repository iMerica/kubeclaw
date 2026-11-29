package secrets

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"context"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	maxStdinSecretBytes = 64 * 1024
	defaultGenBytes     = 32

	labelManagedBy = "app.kubernetes.io/managed-by"
	managedByValue = "kubeclaw"
)

var forbiddenDefaults = map[string]struct{}{
	"changeme":    {},
	"sk-changeme": {},
	"password":    {},
	"secret":      {},
	"default":     {},
}

// Bootstrapper provisions Kubernetes Secrets directly via the Kubernetes API
// (zero subprocesses, zero CLI argv, zero temp key files) and never logs values.
type Bootstrapper struct {
	client    kubernetes.Interface
	lookupEnv func(string) (string, bool)
	logOut    io.Writer
}

// NewBootstrapper creates a Bootstrapper using client and optional logOut writer.
func NewBootstrapper(client kubernetes.Interface, logOut io.Writer) *Bootstrapper {
	return &Bootstrapper{
		client:    client,
		lookupEnv: os.LookupEnv,
		logOut:    logOut,
	}
}

// Bootstrap resolves each SecretInput from its secure source, creates or updates
// the corresponding Kubernetes Secret, zeroes in-memory secret buffers, and
// returns only non-secret SecretRefs.
func (b *Bootstrapper) Bootstrap(ctx context.Context, inputs []SecretInput) (BootstrapResult, error) {
	if b == nil || b.client == nil {
		return BootstrapResult{}, fmt.Errorf("%w: kubernetes client is nil", ErrInvalidSecretInput)
	}
	res := BootstrapResult{
		Refs: make([]SecretRef, 0, len(inputs)),
	}

	for _, in := range inputs {
		if err := validateInput(in); err != nil {
			return res, err
		}

		if in.Source == SourceExisting {
			if err := b.verifyExisting(ctx, in); err != nil {
				return res, err
			}
			b.logf("verified existing secret ref %s -> %s/%s[%s]\n", in.RefName, in.Namespace, in.SecretName, in.Key)
			res.Refs = append(res.Refs, SecretRef{
				RefName:    in.RefName,
				Namespace:  in.Namespace,
				SecretName: in.SecretName,
				Key:        in.Key,
				Source:     in.Source,
			})
			continue
		}

		val, err := b.readSecretValue(in)
		if err != nil {
			return res, err
		}

		applyErr := b.upsertSecret(ctx, in, val)
		clear(val)
		if applyErr != nil {
			return res, applyErr
		}

		b.logf("bootstrapped secret ref %s -> %s/%s[%s] (source=%s)\n", in.RefName, in.Namespace, in.SecretName, in.Key, in.Source)
		res.Refs = append(res.Refs, SecretRef{
			RefName:    in.RefName,
			Namespace:  in.Namespace,
			SecretName: in.SecretName,
			Key:        in.Key,
			Source:     in.Source,
		})
	}

	return res, nil
}

func validateInput(in SecretInput) error {
	if strings.TrimSpace(in.RefName) == "" {
		return fmt.Errorf("%w: refName is required", ErrInvalidSecretInput)
	}
	if strings.TrimSpace(in.Namespace) == "" {
		return fmt.Errorf("%w: namespace is required for %q", ErrInvalidSecretInput, in.RefName)
	}
	if strings.TrimSpace(in.SecretName) == "" {
		return fmt.Errorf("%w: secretName is required for %q", ErrInvalidSecretInput, in.RefName)
	}
	if strings.TrimSpace(in.Key) == "" {
		return fmt.Errorf("%w: key is required for %q", ErrInvalidSecretInput, in.RefName)
	}
	switch in.Source {
	case SourceEnv:
		if strings.TrimSpace(in.EnvVar) == "" {
			return fmt.Errorf("%w: envVar is required when source=env for %q", ErrInvalidSecretInput, in.RefName)
		}
	case SourceStdin:
		if in.Reader == nil {
			return fmt.Errorf("%w: reader is required when source=stdin for %q", ErrInvalidSecretInput, in.RefName)
		}
	case SourceGenerated, SourceExisting:
	default:
		return fmt.Errorf("%w: unsupported source %q for %q", ErrInvalidSecretInput, in.Source, in.RefName)
	}
	return nil
}

func (b *Bootstrapper) readSecretValue(in SecretInput) ([]byte, error) {
	switch in.Source {
	case SourceEnv:
		lookup := b.lookupEnv
		if lookup == nil {
			lookup = os.LookupEnv
		}
		v, ok := lookup(in.EnvVar)
		if !ok || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("%w: environment variable %s is unset or empty", ErrInvalidSecretInput, in.EnvVar)
		}
		raw := []byte(strings.TrimSpace(v))
		if err := rejectForbiddenDefault(in.RefName, raw); err != nil {
			clear(raw)
			return nil, err
		}
		return raw, nil

	case SourceStdin:
		limited := io.LimitReader(in.Reader, maxStdinSecretBytes+1)
		data, err := io.ReadAll(limited)
		if err != nil {
			return nil, fmt.Errorf("read secret %q from stdin: %w", in.RefName, err)
		}
		if len(data) > maxStdinSecretBytes {
			clear(data)
			return nil, fmt.Errorf("%w: stdin secret %q exceeds %d bytes", ErrInvalidSecretInput, in.RefName, maxStdinSecretBytes)
		}
		trimmed := strings.TrimRight(string(data), "\r\n")
		clear(data)
		if strings.TrimSpace(trimmed) == "" {
			return nil, fmt.Errorf("%w: stdin secret %q is empty", ErrInvalidSecretInput, in.RefName)
		}
		raw := []byte(trimmed)
		if err := rejectForbiddenDefault(in.RefName, raw); err != nil {
			clear(raw)
			return nil, err
		}
		return raw, nil

	case SourceGenerated:
		n := in.ByteLength
		if n <= 0 {
			n = defaultGenBytes
		}
		buf := make([]byte, n)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate secret %q: %w", in.RefName, err)
		}
		out := make([]byte, hex.EncodedLen(len(buf)))
		hex.Encode(out, buf)
		clear(buf)
		return out, nil

	default:
		return nil, fmt.Errorf("%w: unsupported source %q", ErrInvalidSecretInput, in.Source)
	}
}

func rejectForbiddenDefault(refName string, val []byte) error {
	lower := strings.ToLower(strings.TrimSpace(string(val)))
	if _, bad := forbiddenDefaults[lower]; bad {
		return fmt.Errorf("%w: ref %q uses a forbidden placeholder value", ErrInsecureDefault, refName)
	}
	return nil
}

func (b *Bootstrapper) verifyExisting(ctx context.Context, in SecretInput) error {
	sec, err := b.client.CoreV1().Secrets(in.Namespace).Get(ctx, in.SecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("%w: %s/%s", ErrSecretNotFound, in.Namespace, in.SecretName)
	}
	if err != nil {
		return fmt.Errorf("get secret %s/%s: %w", in.Namespace, in.SecretName, err)
	}
	val, ok := sec.Data[in.Key]
	if !ok || len(val) == 0 {
		return fmt.Errorf("%w: key %q missing or empty in %s/%s", ErrSecretNotFound, in.Key, in.Namespace, in.SecretName)
	}
	return nil
}

func (b *Bootstrapper) upsertSecret(ctx context.Context, in SecretInput, val []byte) error {
	secClient := b.client.CoreV1().Secrets(in.Namespace)
	existing, err := secClient.Get(ctx, in.SecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      in.SecretName,
				Namespace: in.Namespace,
				Labels: map[string]string{
					labelManagedBy: managedByValue,
				},
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{
				in.Key: append([]byte(nil), val...),
			},
		}
		if _, err := secClient.Create(ctx, sec, metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("create secret %s/%s: %w", in.Namespace, in.SecretName, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("get secret %s/%s: %w", in.Namespace, in.SecretName, err)
	}

	updated := existing.DeepCopy()
	if updated.Labels == nil {
		updated.Labels = map[string]string{}
	}
	updated.Labels[labelManagedBy] = managedByValue
	if updated.Data == nil {
		updated.Data = map[string][]byte{}
	}
	updated.Data[in.Key] = append([]byte(nil), val...)
	if _, err := secClient.Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("update secret %s/%s: %w", in.Namespace, in.SecretName, err)
	}
	return nil
}

func (b *Bootstrapper) logf(format string, args ...any) {
	if b.logOut != nil {
		_, _ = fmt.Fprintf(b.logOut, format, args...)
	}
}

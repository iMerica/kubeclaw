package configfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"gopkg.in/yaml.v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/policy/credential"
	"github.com/iMerica/kubeclaw/internal/policy/model"
	policyschema "github.com/iMerica/kubeclaw/internal/policy/schema"
	"github.com/iMerica/kubeclaw/internal/storage"
	"github.com/iMerica/kubeclaw/internal/tools"
)

// openClawDocument is the strict YAML wire envelope for OpenClaw config files.
// It mirrors v1alpha1.OpenClaw with explicit yaml tags on Kubernetes ObjectMeta/TypeMeta
// fields so yaml.v3 KnownFields(true) and 2-space deterministic encoding work cleanly
// without altering api/v1alpha1 structs.
type openClawDocument struct {
	APIVersion string                `yaml:"apiVersion"`
	Kind       string                `yaml:"kind"`
	Metadata   *openClawMetadata     `yaml:"metadata,omitempty"`
	Spec       v1alpha1.OpenClawSpec `yaml:"spec"`
	Status     *openClawStatusDoc    `yaml:"status,omitempty"`
}

type openClawMetadata struct {
	Name              string            `yaml:"name,omitempty"`
	GenerateName      string            `yaml:"generateName,omitempty"`
	Namespace         string            `yaml:"namespace,omitempty"`
	Labels            map[string]string `yaml:"labels,omitempty"`
	Annotations       map[string]string `yaml:"annotations,omitempty"`
	Finalizers        []string          `yaml:"finalizers,omitempty"`
	UID               string            `yaml:"uid,omitempty"`
	ResourceVersion   string            `yaml:"resourceVersion,omitempty"`
	Generation        int64             `yaml:"generation,omitempty"`
	CreationTimestamp *time.Time        `yaml:"creationTimestamp,omitempty"`
}

type openClawStatusDoc struct {
	ObservedGeneration int64                       `yaml:"observedGeneration,omitempty"`
	Phase              v1alpha1.OpenClawPhase      `yaml:"phase,omitempty"`
	Target             v1alpha1.RuntimeTarget      `yaml:"target,omitempty"`
	DurabilityTier     v1alpha1.DurabilityTier     `yaml:"durabilityTier,omitempty"`
	Endpoint           string                      `yaml:"endpoint,omitempty"`
	Conditions         []openClawConditionDoc      `yaml:"conditions,omitempty"`
	Diagnostics        *v1alpha1.StatusDiagnostics `yaml:"diagnostics,omitempty"`
}

type openClawConditionDoc struct {
	Type               string     `yaml:"type"`
	Status             string     `yaml:"status"`
	ObservedGeneration int64      `yaml:"observedGeneration,omitempty"`
	LastTransitionTime *time.Time `yaml:"lastTransitionTime,omitempty"`
	Reason             string     `yaml:"reason,omitempty"`
	Message            string     `yaml:"message,omitempty"`
}

// LoadFile reads a single OpenClaw YAML configuration file from path, decodes it
// strictly with KnownFields(true), and runs full contract validation.
func LoadFile(path string) (*v1alpha1.OpenClaw, error) {
	if path == "" {
		return nil, errors.New("config file path must not be empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %s: %w", path, err)
	}
	oc, err := LoadBytes(data)
	if err != nil {
		return nil, fmt.Errorf("load config file %s: %w", path, err)
	}
	return oc, nil
}

// LoadBytes decodes a single OpenClaw YAML document strictly using yaml.v3
// KnownFields(true) and runs full validation across runtime, network,
// credentials, model, persistence, and tools contracts.
func LoadBytes(data []byte) (*v1alpha1.OpenClaw, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("empty YAML configuration: expected a kubeclaw.ai/v1alpha1 OpenClaw document")
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var doc openClawDocument
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("empty YAML configuration: expected a kubeclaw.ai/v1alpha1 OpenClaw document")
		}
		return nil, fmt.Errorf("decode OpenClaw YAML: %w", err)
	}

	// Reject multi-document streams to prevent silent partial loading.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("multiple YAML documents are not supported (expected a single OpenClaw document)")
		}
		return nil, fmt.Errorf("unexpected trailing YAML document: %w", err)
	}

	oc := doc.toOpenClaw()
	if err := Validate(oc); err != nil {
		return nil, err
	}
	return oc, nil
}

// Validate runs full schema, security-invariant, and target-capability validation
// on an OpenClaw configuration without mutating it.
func Validate(oc *v1alpha1.OpenClaw) error {
	if oc == nil {
		return errors.New("OpenClaw configuration is nil")
	}

	expectedAPIVersion := v1alpha1.GroupVersion.String()
	if oc.APIVersion != expectedAPIVersion {
		return fmt.Errorf("invalid apiVersion %q: expected %q", oc.APIVersion, expectedAPIVersion)
	}
	if oc.Kind != v1alpha1.OpenClawKind && oc.Kind != v1alpha1.WorkloadKind {
		return fmt.Errorf("invalid kind %q: expected %q", oc.Kind, v1alpha1.WorkloadKind)
	}

	if err := v1alpha1.ValidateRuntimeSpec(oc.Spec.Runtime, oc.Spec.Isolation, oc.Spec.Scale); err != nil {
		return err
	}

	target := oc.Spec.Runtime.Target
	if target == "" {
		target = v1alpha1.RuntimeTargetLocal
	}
	if _, err := policyschema.ValidateAndNormalize(oc.Spec.Network, target); err != nil {
		return err
	}

	isoLevel := oc.Spec.Isolation.Level
	if isoLevel == "" {
		isoLevel = v1alpha1.IsolationLevelSandboxed
	}
	if _, err := credential.ValidateCredentials(oc.Spec.Credentials, oc.Spec.Network, isoLevel); err != nil {
		return err
	}

	if _, err := model.ValidateModel(oc.Spec.Model, oc.Spec.Network, oc.Spec.Credentials); err != nil {
		return err
	}

	if _, err := storage.NormalizePersistence(oc.Spec.Persistence); err != nil {
		return err
	}

	if _, err := tools.NormalizeTools(oc.Spec.Tools); err != nil {
		return err
	}

	return nil
}

// Encode serializes oc to canonical, deterministic YAML with 2-space indentation.
func Encode(oc *v1alpha1.OpenClaw) ([]byte, error) {
	if oc == nil {
		return nil, errors.New("cannot encode nil OpenClaw configuration")
	}

	doc := fromOpenClaw(oc)

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("encode OpenClaw YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("finalize OpenClaw YAML encoder: %w", err)
	}
	return buf.Bytes(), nil
}

// WithTarget returns a deep copy of oc with spec.runtime.target switched to target
// and re-validated for the new target. Unsupported target capabilities (such as
// non-portable network extensions promoted to kubernetes) fail closed.
func WithTarget(oc *v1alpha1.OpenClaw, target v1alpha1.RuntimeTarget) (*v1alpha1.OpenClaw, error) {
	if oc == nil {
		return nil, errors.New("OpenClaw configuration is nil")
	}
	if target == "" {
		return nil, &v1alpha1.CapabilityError{
			Reason:  v1alpha1.CapabilityErrorUnsupportedTarget,
			Field:   "spec.runtime.target",
			Message: fmt.Sprintf("runtime target must not be empty; expected %q or %q", v1alpha1.RuntimeTargetLocal, v1alpha1.RuntimeTargetKubernetes),
		}
	}

	cp := oc.DeepCopy()
	cp.Spec.Runtime.Target = target
	if err := Validate(cp); err != nil {
		return nil, err
	}
	return cp, nil
}

func (d *openClawDocument) toOpenClaw() *v1alpha1.OpenClaw {
	oc := &v1alpha1.OpenClaw{
		TypeMeta: metav1.TypeMeta{
			APIVersion: d.APIVersion,
			Kind:       d.Kind,
		},
		Spec: d.Spec,
	}

	if d.Metadata != nil {
		oc.ObjectMeta = metav1.ObjectMeta{
			Name:            d.Metadata.Name,
			GenerateName:    d.Metadata.GenerateName,
			Namespace:       d.Metadata.Namespace,
			Labels:          d.Metadata.Labels,
			Annotations:     d.Metadata.Annotations,
			Finalizers:      d.Metadata.Finalizers,
			UID:             types.UID(d.Metadata.UID),
			ResourceVersion: d.Metadata.ResourceVersion,
			Generation:      d.Metadata.Generation,
		}
		if d.Metadata.CreationTimestamp != nil {
			oc.ObjectMeta.CreationTimestamp = metav1.NewTime(*d.Metadata.CreationTimestamp)
		}
	}

	if d.Status != nil {
		oc.Status.ObservedGeneration = d.Status.ObservedGeneration
		oc.Status.Phase = d.Status.Phase
		oc.Status.Target = d.Status.Target
		oc.Status.DurabilityTier = d.Status.DurabilityTier
		oc.Status.Endpoint = d.Status.Endpoint
		oc.Status.Diagnostics = d.Status.Diagnostics.DeepCopy()
		if len(d.Status.Conditions) > 0 {
			oc.Status.Conditions = make([]metav1.Condition, 0, len(d.Status.Conditions))
			for _, c := range d.Status.Conditions {
				cond := metav1.Condition{
					Type:               c.Type,
					Status:             metav1.ConditionStatus(c.Status),
					ObservedGeneration: c.ObservedGeneration,
					Reason:             c.Reason,
					Message:            c.Message,
				}
				if c.LastTransitionTime != nil {
					cond.LastTransitionTime = metav1.NewTime(*c.LastTransitionTime)
				}
				oc.Status.Conditions = append(oc.Status.Conditions, cond)
			}
		}
	}

	return oc
}

func fromOpenClaw(oc *v1alpha1.OpenClaw) openClawDocument {
	apiVersion := oc.APIVersion
	if apiVersion == "" {
		apiVersion = v1alpha1.GroupVersion.String()
	}
	kind := oc.Kind
	if kind == "" {
		kind = v1alpha1.WorkloadKind
	}

	doc := openClawDocument{
		APIVersion: apiVersion,
		Kind:       kind,
		Spec:       oc.Spec,
	}

	if !isEmptyMetadata(oc.ObjectMeta) {
		meta := &openClawMetadata{
			Name:            oc.Name,
			GenerateName:    oc.GenerateName,
			Namespace:       oc.Namespace,
			Labels:          oc.Labels,
			Annotations:     oc.Annotations,
			Finalizers:      oc.Finalizers,
			UID:             string(oc.UID),
			ResourceVersion: oc.ResourceVersion,
			Generation:      oc.Generation,
		}
		if !oc.CreationTimestamp.IsZero() {
			t := oc.CreationTimestamp.Time
			meta.CreationTimestamp = &t
		}
		doc.Metadata = meta
	}

	if hasStatus(oc.Status) {
		st := &openClawStatusDoc{
			ObservedGeneration: oc.Status.ObservedGeneration,
			Phase:              oc.Status.Phase,
			Target:             oc.Status.Target,
			DurabilityTier:     oc.Status.DurabilityTier,
			Endpoint:           oc.Status.Endpoint,
			Diagnostics:        oc.Status.Diagnostics.DeepCopy(),
		}
		if len(oc.Status.Conditions) > 0 {
			st.Conditions = make([]openClawConditionDoc, 0, len(oc.Status.Conditions))
			for _, c := range oc.Status.Conditions {
				cd := openClawConditionDoc{
					Type:               c.Type,
					Status:             string(c.Status),
					ObservedGeneration: c.ObservedGeneration,
					Reason:             c.Reason,
					Message:            c.Message,
				}
				if !c.LastTransitionTime.IsZero() {
					t := c.LastTransitionTime.Time
					cd.LastTransitionTime = &t
				}
				st.Conditions = append(st.Conditions, cd)
			}
		}
		doc.Status = st
	}

	return doc
}

func hasStatus(st v1alpha1.OpenClawStatus) bool {
	return st.ObservedGeneration != 0 ||
		st.Phase != "" ||
		st.Target != "" ||
		st.DurabilityTier != "" ||
		st.Endpoint != "" ||
		len(st.Conditions) > 0 ||
		st.Diagnostics != nil
}

func isEmptyMetadata(m metav1.ObjectMeta) bool {
	return m.Name == "" &&
		m.GenerateName == "" &&
		m.Namespace == "" &&
		len(m.Labels) == 0 &&
		len(m.Annotations) == 0 &&
		len(m.Finalizers) == 0 &&
		m.UID == "" &&
		m.ResourceVersion == "" &&
		m.Generation == 0 &&
		m.CreationTimestamp.IsZero()
}

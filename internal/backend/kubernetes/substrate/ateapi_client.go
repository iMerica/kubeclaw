package substrate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// DefaultAteapiCallTimeout bounds each ateapi RPC when the caller context has no
// earlier deadline.
const DefaultAteapiCallTimeout = 15 * time.Second

// maxAteapiListPages bounds pagination so a misbehaving server cannot keep the
// client looping.
const maxAteapiListPages = 1000

// BearerTokenSource returns the bearer token sent on every ateapi RPC (a
// projected ServiceAccount token with audience api.ate-system.svc).
type BearerTokenSource func(ctx context.Context) (string, error)

var (
	workerPoolGVR = bootstrap.WorkerPoolGVR
	namespaceGVR  = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
)

// GRPCSubstrateClientConfig configures GRPCSubstrateClient.
type GRPCSubstrateClientConfig struct {
	// Target is the gRPC dial target, e.g. "dns:///api.ate-system.svc:443".
	Target string
	// ServerName is the TLS server name (servicedns.podcert.ate.dev identity,
	// "api.ate-system.svc").
	ServerName string
	// RootCAs trusts the servicedns.podcert.ate.dev ClusterTrustBundle. Required.
	RootCAs *x509.CertPool
	// Token supplies the per-RPC bearer token. Required.
	Token BearerTokenSource
	// Dynamic is the Kubernetes dynamic client for ate.dev/v1 WorkerPool and
	// worker Namespaces. Required (WorkerPool is a CRD, not an ateapi resource).
	Dynamic dynamic.Interface
	// CallTimeout bounds each RPC (defaults to DefaultAteapiCallTimeout).
	CallTimeout time.Duration
	// ContextDialer overrides the transport dialer (tests use bufconn). TLS and
	// bearer authentication still apply.
	ContextDialer func(ctx context.Context, addr string) (net.Conn, error)
}

// GRPCSubstrateClient implements SubstrateClient against the live Agent
// Substrate v1.0.1 control plane: Atespace, ActorTemplate and Actor through
// ate-api-server (substrate.ateapi.v1.Control, TLS + bearer), WorkerPool
// through the Kubernetes API (ate.dev/v1). Every error fails closed and keeps
// only the gRPC or Kubernetes status code; server messages and tokens are
// never placed in errors.
//
// ateapi has no labels, annotations, generation, OpenClaw config or ingress
// auth fields on these resources. Those fields are echoed from the request and
// kept in a per-process side table; after a restart GetActor reconstructs
// TemplateName, state, worker assignment and volumes from the server only.
type GRPCSubstrateClient struct {
	conn        *grpc.ClientConn
	ctl         ateapi.ControlClient
	dyn         dynamic.Interface
	callTimeout time.Duration

	mu    sync.Mutex
	known map[string]Actor // atespace/name -> last requested KubeClaw-only fields
}

var _ SubstrateClient = (*GRPCSubstrateClient)(nil)

type bearerCreds struct{ src BearerTokenSource }

func (b bearerCreds) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	tok, err := b.src(ctx)
	if err != nil {
		return nil, errors.New("ateapi bearer token unavailable")
	}
	tok = strings.TrimSpace(tok)
	if tok == "" || strings.ContainsAny(tok, "\r\n\t ") {
		return nil, errors.New("ateapi bearer token empty or malformed")
	}
	return map[string]string{"authorization": "Bearer " + tok}, nil
}

func (bearerCreds) RequireTransportSecurity() bool { return true }

func ateapiUnavailable(msg string) error {
	return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
		msg, "configure the substrate client with TLS roots, server name, bearer token source and a Kubernetes dynamic client",
		backend.ErrBackendUnavailable)
}

func ateapiViolation(msg string) error {
	return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
		msg, "the live Agent Substrate resource does not match what KubeClaw requested or models; refusing to trust it",
		backend.ErrPolicyViolation)
}

func capabilityErr(msg, remediation string) error {
	return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
		msg, remediation, backend.ErrCapabilityUnsupported)
}

// NewGRPCSubstrateClient validates cfg and creates a lazily connecting client.
// Plaintext, InsecureSkipVerify and anonymous access are not possible.
func NewGRPCSubstrateClient(cfg GRPCSubstrateClientConfig) (*GRPCSubstrateClient, error) {
	switch {
	case strings.TrimSpace(cfg.Target) == "":
		return nil, ateapiUnavailable("ateapi target must not be empty")
	case strings.TrimSpace(cfg.ServerName) == "":
		return nil, ateapiUnavailable("ateapi TLS server name must not be empty")
	case cfg.RootCAs == nil:
		return nil, ateapiUnavailable("ateapi TLS root CAs must be set (no system-roots or insecure fallback)")
	case cfg.Token == nil:
		return nil, ateapiUnavailable("ateapi bearer token source must be set")
	case cfg.Dynamic == nil:
		return nil, ateapiUnavailable("Kubernetes dynamic client must be set for ate.dev/v1 WorkerPool")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    cfg.RootCAs,
		ServerName: strings.TrimSpace(cfg.ServerName),
	}
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithPerRPCCredentials(bearerCreds{src: cfg.Token}),
	}
	if cfg.ContextDialer != nil {
		opts = append(opts, grpc.WithContextDialer(cfg.ContextDialer))
	}
	conn, err := grpc.NewClient(strings.TrimSpace(cfg.Target), opts...)
	if err != nil {
		return nil, ateapiUnavailable("ateapi client construction failed")
	}
	c := &GRPCSubstrateClient{
		conn:        conn,
		ctl:         ateapi.NewControlClient(conn),
		dyn:         cfg.Dynamic,
		callTimeout: cfg.CallTimeout,
		known:       map[string]Actor{},
	}
	if c.callTimeout <= 0 {
		c.callTimeout = DefaultAteapiCallTimeout
	}
	return c, nil
}

// Close releases the underlying connection.
func (c *GRPCSubstrateClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *GRPCSubstrateClient) ready() error {
	if c == nil || c.ctl == nil || c.dyn == nil {
		return ateapiUnavailable("substrate client is not initialized")
	}
	return nil
}

func (c *GRPCSubstrateClient) callCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.callTimeout)
}

// ateapiErr maps a gRPC error to a backend error, keeping only the code.
func ateapiErr(op, atespace, name string, err error) error {
	code := status.Code(err)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		code = codes.DeadlineExceeded
	}
	msg := fmt.Sprintf("ateapi %s %s/%s failed: grpc code %s", op, atespace, name, code)
	return codeErr(code, msg)
}

func codeErr(code codes.Code, msg string) error {
	switch code {
	case codes.NotFound:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			msg, "", backend.ErrNotFound)
	case codes.InvalidArgument, codes.OutOfRange:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			msg, "the Agent Substrate control plane rejected the request; fix the workload specification", backend.ErrPolicyViolation)
	case codes.AlreadyExists, codes.Aborted, codes.FailedPrecondition:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeConflict,
			msg, "retry after re-reading the current resource", backend.ErrConflict)
	case codes.Unauthenticated, codes.PermissionDenied, codes.Unimplemented:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeBackendUnavailable,
			msg, "check the ateapi bearer token audience and authz bootstrap owners", backend.ErrBackendUnavailable)
	default:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeTransient,
			msg, "retry once Agent Substrate control-plane connectivity is healthy", backend.ErrTransient)
	}
}

// kubeErr maps a Kubernetes API error to a backend error, keeping only the reason.
func kubeErr(op, namespace, name string, err error) error {
	reason := apierrors.ReasonForError(err)
	msg := fmt.Sprintf("kubernetes %s %s/%s failed: reason %s", op, namespace, name, reason)
	switch {
	case apierrors.IsNotFound(err):
		return codeErr(codes.NotFound, msg)
	case apierrors.IsInvalid(err), apierrors.IsBadRequest(err):
		return codeErr(codes.InvalidArgument, msg)
	case apierrors.IsConflict(err), apierrors.IsAlreadyExists(err):
		return codeErr(codes.Aborted, msg)
	case apierrors.IsUnauthorized(err), apierrors.IsForbidden(err):
		return codeErr(codes.PermissionDenied, msg)
	default:
		return codeErr(codes.Unavailable, msg)
	}
}

// rejectUnknownFields walks m recursively and fails if any message at any depth
// carries unknown fields (they may encode effects KubeClaw cannot see).
func rejectUnknownFields(m protoreflect.Message, path string) error {
	if m == nil || !m.IsValid() {
		return nil
	}
	if len(m.GetUnknown()) > 0 {
		return ateapiViolation(fmt.Sprintf("ateapi response carries unknown fields at %s", path))
	}
	var err error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		fp := path + "." + string(fd.Name())
		switch {
		case fd.IsList():
			if fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind {
				l := v.List()
				for i := 0; i < l.Len() && err == nil; i++ {
					err = rejectUnknownFields(l.Get(i).Message(), fmt.Sprintf("%s[%d]", fp, i))
				}
			}
		case fd.IsMap():
			vd := fd.MapValue()
			if vd.Kind() == protoreflect.MessageKind || vd.Kind() == protoreflect.GroupKind {
				v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
					err = rejectUnknownFields(mv.Message(), fmt.Sprintf("%s[%v]", fp, k.Interface()))
					return err == nil
				})
			}
		case fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind:
			err = rejectUnknownFields(v.Message(), fp)
		}
		return err == nil
	})
	return err
}

func checkMeta(md *ateapi.ResourceMetadata, kind, atespace, name string) error {
	if md == nil {
		return ateapiViolation(fmt.Sprintf("ateapi returned %s without metadata", kind))
	}
	if md.GetAtespace() != atespace || md.GetName() != name {
		return ateapiViolation(fmt.Sprintf("ateapi returned %s metadata that does not match %s/%s", kind, atespace, name))
	}
	return nil
}

func validName(kind string, vals ...string) error {
	for _, v := range vals {
		if strings.TrimSpace(v) == "" || strings.TrimSpace(v) != v {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				kind+" identifiers must be non-empty and untrimmed", "provide valid identifiers", intent.ErrValidation)
		}
	}
	return nil
}

func actorKey(atespace, name string) string { return atespace + "/" + name }

// ---- Atespace ----

func (c *GRPCSubstrateClient) EnsureAtespace(ctx context.Context, spec Atespace) (Atespace, error) {
	if err := c.ready(); err != nil {
		return Atespace{}, err
	}
	if err := validName("atespace", spec.Name); err != nil {
		return Atespace{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	resp, err := c.ctl.GetAtespace(cctx, &ateapi.GetAtespaceRequest{Atespace: &ateapi.ObjectRef{Name: spec.Name}})
	if status.Code(err) == codes.NotFound {
		resp, err = c.ctl.CreateAtespace(cctx, &ateapi.CreateAtespaceRequest{
			Atespace: &ateapi.Atespace{Metadata: &ateapi.ResourceMetadata{Name: spec.Name}},
		})
		if status.Code(err) == codes.AlreadyExists {
			resp, err = c.ctl.GetAtespace(cctx, &ateapi.GetAtespaceRequest{Atespace: &ateapi.ObjectRef{Name: spec.Name}})
		}
	}
	if err != nil {
		return Atespace{}, ateapiErr("ensure atespace", spec.Name, "-", err)
	}
	if err := rejectUnknownFields(resp.ProtoReflect(), "Atespace"); err != nil {
		return Atespace{}, err
	}
	if err := checkMeta(resp.GetMetadata(), "Atespace", "", spec.Name); err != nil {
		return Atespace{}, err
	}
	if resp.GetMetadata().GetDeleteTime() != nil {
		return Atespace{}, codeErr(codes.FailedPrecondition, fmt.Sprintf("atespace %s is being deleted", spec.Name))
	}
	return spec.Clone(), nil
}

func (c *GRPCSubstrateClient) DeleteAtespace(ctx context.Context, name string) error {
	if err := c.ready(); err != nil {
		return err
	}
	if err := validName("atespace", name); err != nil {
		return err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	if _, err := c.ctl.DeleteAtespace(cctx, &ateapi.DeleteAtespaceRequest{Atespace: &ateapi.ObjectRef{Name: name}}); err != nil {
		return ateapiErr("delete atespace", name, "-", err)
	}
	return nil
}

// ---- WorkerPool (ate.dev/v1 CRD) ----

func validateWorkerPoolSpec(spec WorkerPool) error {
	if err := validName("worker pool", spec.Namespace, spec.Name); err != nil {
		return err
	}
	if err := bootstrap.ValidateImageReference(spec.WorkerImage, true); err != nil {
		return err
	}
	if len(spec.SandboxClasses) != 1 || spec.SandboxClasses[0].Name != GVisorSandboxClass {
		return capabilityErr("worker pool must declare exactly the gvisor sandbox class (never runc)", "configure sandbox class gvisor")
	}
	if spec.MemoryLimitBytes <= 0 || spec.CPULimitMillicores <= 0 {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"worker pool must set CPU and memory limits", "compile the WorkerPool with substrate.Compile", intent.ErrValidation)
	}
	return nil
}

func workerPoolObject(spec WorkerPool) *unstructured.Unstructured {
	labels := map[string]any{}
	for k, v := range spec.Labels {
		labels[k] = v
	}
	annotations := map[string]any{}
	for k, v := range spec.Annotations {
		annotations[k] = v
	}
	md := map[string]any{"name": spec.Name, "namespace": spec.Namespace, "labels": labels}
	if len(annotations) > 0 {
		md["annotations"] = annotations
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": AteAPIGroupVersion,
		"kind":       "WorkerPool",
		"metadata":   md,
		"spec": map[string]any{
			"replicas":       int64(spec.Replicas),
			"workerImage":    spec.WorkerImage,
			"sandboxClasses": []any{map[string]any{"name": GVisorSandboxClass}},
			"template": map[string]any{
				"resources": map[string]any{
					"limits": map[string]any{
						"cpu":    fmt.Sprintf("%dm", spec.CPULimitMillicores),
						"memory": fmt.Sprintf("%d", spec.MemoryLimitBytes),
					},
					"requests": map[string]any{
						"cpu":    fmt.Sprintf("%dm", spec.CPURequestMillicores),
						"memory": fmt.Sprintf("%d", spec.MemoryRequestBytes),
					},
				},
			},
		},
	}}
}

func (c *GRPCSubstrateClient) ensureNamespace(ctx context.Context, name string, labels map[string]string) error {
	nsc := c.dyn.Resource(namespaceGVR)
	_, err := nsc.Get(ctx, name, metav1.GetOptions{})
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return kubeErr("get namespace", "-", name, err)
	}
	l := map[string]any{}
	for k, v := range labels {
		l[k] = v
	}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Namespace",
		"metadata": map[string]any{"name": name, "labels": l},
	}}
	if _, err := nsc.Create(ctx, obj, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return kubeErr("create namespace", "-", name, err)
	}
	return nil
}

func (c *GRPCSubstrateClient) EnsureWorkerPool(ctx context.Context, spec WorkerPool) (WorkerPool, error) {
	if err := c.ready(); err != nil {
		return WorkerPool{}, err
	}
	if err := validateWorkerPoolSpec(spec); err != nil {
		return WorkerPool{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	nsLabels := map[string]string{
		LabelTenant:              spec.TenantID,
		LabelWorkerPoolIsolation: WorkerPoolIsolationValue,
	}
	if v := spec.Labels[ownership.LabelManagedBy]; v != "" {
		nsLabels[ownership.LabelManagedBy] = v
	}
	if err := c.ensureNamespace(cctx, spec.Namespace, nsLabels); err != nil {
		return WorkerPool{}, err
	}
	rc := c.dyn.Resource(workerPoolGVR).Namespace(spec.Namespace)
	desired := workerPoolObject(spec)
	cur, err := rc.Get(cctx, spec.Name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		cur, err = rc.Create(cctx, desired, metav1.CreateOptions{})
		if err != nil {
			return WorkerPool{}, kubeErr("create workerpool", spec.Namespace, spec.Name, err)
		}
	case err != nil:
		return WorkerPool{}, kubeErr("get workerpool", spec.Namespace, spec.Name, err)
	default:
		desired.SetResourceVersion(cur.GetResourceVersion())
		cur, err = rc.Update(cctx, desired, metav1.UpdateOptions{})
		if err != nil {
			return WorkerPool{}, kubeErr("update workerpool", spec.Namespace, spec.Name, err)
		}
	}
	out := spec.Clone()
	out.ResolvedSandboxClasses = resolvedSandboxClasses(cur)
	return out, nil
}

// resolvedSandboxClasses reads WorkerPool.status.sandboxClasses entries whose
// Resolved condition is True. Anything else is left out (not resolved).
func resolvedSandboxClasses(obj *unstructured.Unstructured) map[string]string {
	if obj == nil {
		return nil
	}
	items, _, _ := unstructured.NestedSlice(obj.Object, "status", "sandboxClasses")
	var out map[string]string
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		name, _, _ := unstructured.NestedString(m, "name")
		cfg, _, _ := unstructured.NestedString(m, "configRef", "name")
		conds, _, _ := unstructured.NestedSlice(m, "conditions")
		resolved := false
		for _, cd := range conds {
			cm, ok := cd.(map[string]any)
			if ok && cm["type"] == "Resolved" && cm["status"] == "True" {
				resolved = true
			}
		}
		if name != "" && cfg != "" && resolved {
			if out == nil {
				out = map[string]string{}
			}
			out[name] = cfg
		}
	}
	return out
}

func (c *GRPCSubstrateClient) DeleteWorkerPool(ctx context.Context, namespace, name string) error {
	if err := c.ready(); err != nil {
		return err
	}
	if err := validName("worker pool", namespace, name); err != nil {
		return err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	if err := c.dyn.Resource(workerPoolGVR).Namespace(namespace).Delete(cctx, name, metav1.DeleteOptions{}); err != nil {
		return kubeErr("delete workerpool", namespace, name, err)
	}
	return nil
}

// ---- ActorTemplate ----

// fidelityToProto maps KubeClaw fidelity to ateapi v1.0.1. ateapi has no NONE
// level and rejects UNSPECIFIED (F7 / ADR-016.1): both fail closed here and are
// never put on the wire.
func fidelityToProto(f SnapshotFidelity) (ateapi.SnapshotFidelity, error) {
	switch f {
	case SnapshotFidelityVolumes:
		return ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_VOLUMES, nil
	case SnapshotFidelityRootFS:
		return ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_ROOTFS, nil
	case SnapshotFidelityMemory:
		return ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY, nil
	case SnapshotFidelityNone:
		return 0, capabilityErr("SNAPSHOT_FIDELITY_NONE does not exist in Agent Substrate v1.0.1 (ADR-016.1); production always snapshots",
			"use SNAPSHOT_FIDELITY_VOLUMES, ROOTFS or MEMORY and mediated or file credentials")
	default:
		return 0, capabilityErr(fmt.Sprintf("snapshot fidelity %q cannot be sent to Agent Substrate v1.0.1", f),
			"set an explicit SNAPSHOT_FIDELITY_VOLUMES, ROOTFS or MEMORY")
	}
}

func fidelityFromProto(f ateapi.SnapshotFidelity) (SnapshotFidelity, error) {
	switch f {
	case ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_VOLUMES:
		return SnapshotFidelityVolumes, nil
	case ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_ROOTFS:
		return SnapshotFidelityRootFS, nil
	case ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY:
		return SnapshotFidelityMemory, nil
	default:
		return "", ateapiViolation(fmt.Sprintf("ateapi returned unmodelled snapshot fidelity %d", f))
	}
}

func actorTemplateToProto(t ActorTemplate) (*ateapi.ActorTemplate, error) {
	if err := validName("actor template", t.Atespace, t.Name); err != nil {
		return nil, err
	}
	if t.SandboxClass != GVisorSandboxClass || t.WorkerSelector[LabelSandboxClass] != GVisorSandboxClass {
		return nil, capabilityErr("actor template must select gvisor worker pools (never runc)", "compile the template with substrate.Compile")
	}
	if len(t.Containers) == 0 {
		return nil, ateapiViolation("actor template must define at least one container")
	}
	fid, err := fidelityToProto(t.SnapshotConfig.PreferredFidelity)
	if err != nil {
		return nil, err
	}
	golden := ateapi.GoldenSnapshotMode_GOLDEN_SNAPSHOT_MODE_DISABLED
	if t.SnapshotConfig.GoldenSnapshot {
		golden = ateapi.GoldenSnapshotMode_GOLDEN_SNAPSHOT_MODE_ENABLED
	}
	out := &ateapi.ActorTemplate{
		Metadata:       &ateapi.ResourceMetadata{Atespace: t.Atespace, Name: t.Name},
		WorkerSelector: &ateapi.Selector{MatchLabels: maps.Clone(t.WorkerSelector)},
		Resources: &ateapi.ResourceRequirements{Limits: &ateapi.Resources{
			CpuMillicores: t.Resources.CPUMillicores, MemoryBytes: t.Resources.MemoryBytes,
		}},
		SnapshotConfig: &ateapi.SnapshotConfig{
			PreferredFidelity:    fid,
			GoldenSnapshotConfig: &ateapi.GoldenSnapshotConfig{Mode: golden},
		},
	}
	for _, c := range t.Containers {
		if err := bootstrap.ValidateImageReference(c.Image, true); err != nil {
			return nil, err
		}
		sc := c.SecurityContext
		// ateapi v1.0.1 SecurityContext carries capabilities only (ADR-016).
		// Requests that need a field it cannot carry to be root or privileged
		// are refused; non-root identity comes from the digest-pinned image USER.
		if !sc.RunAsNonRoot || sc.RunAsUser == 0 || sc.RunAsGroup == 0 || sc.AllowPrivilegeEscalation || !slices.Contains(sc.CapabilitiesDrop, "ALL") {
			return nil, ateapiViolation(fmt.Sprintf("container %q security context must be non-root, no privilege escalation, drop ALL", c.Name))
		}
		pc := &ateapi.Container{
			Name:            c.Name,
			Image:           c.Image,
			Args:            slices.Clone(c.Args),
			SecurityContext: &ateapi.SecurityContext{Capabilities: &ateapi.Capabilities{Drop: slices.Clone(sc.CapabilitiesDrop)}},
		}
		for _, e := range c.Env {
			if err := validateTemplateEnvName(e.Name); err != nil {
				return nil, err
			}
			if err := validateGoldenTemplateEnvVar(e); err != nil {
				return nil, err
			}
			pc.Env = append(pc.Env, &ateapi.EnvVar{Name: e.Name, Value: e.Value})
		}
		if p := c.WakeupProbe; p != nil {
			pc.WakeupProbe = &ateapi.WakeupProbe{
				HttpGet:        &ateapi.HttpGetAction{Path: p.Path, Port: p.Port},
				TimeoutSeconds: p.TimeoutSeconds,
			}
		}
		for _, m := range c.VolumeMounts {
			if m.ReadOnly {
				return nil, capabilityErr(fmt.Sprintf("read-only mount %q is not expressible in ateapi v1.0.1", m.Name), "remove ReadOnly from the mount")
			}
			pc.VolumeMounts = append(pc.VolumeMounts, &ateapi.VolumeMount{Name: m.Name, MountPath: m.MountPath})
		}
		out.Containers = append(out.Containers, pc)
	}
	for _, v := range t.Volumes {
		pv := &ateapi.Volume{Name: v.Name}
		switch v.Kind {
		case VolumeKindDurableDir:
			pv.DurableDir = &ateapi.DurableDirVolumeSource{}
		case VolumeKindExternal:
			if v.SizeBytes <= 0 || strings.TrimSpace(v.CSIDriverConfigName) == "" {
				return nil, ateapiViolation(fmt.Sprintf("external volume %q needs a size and storage class", v.Name))
			}
			pv.External = &ateapi.ExternalVolumeSource{Template: &ateapi.ExternalVolumeTemplate{
				CapacityBytes: v.SizeBytes, StorageClassName: v.CSIDriverConfigName,
			}}
		default:
			return nil, ateapiViolation(fmt.Sprintf("volume %q has unsupported kind %q", v.Name, v.Kind))
		}
		out.Volumes = append(out.Volumes, pv)
	}
	return out, nil
}

// allowedTemplateEnvNames is the closed set of ActorTemplate env names. Env is
// snapshotted (ADR-016.4), so only non-secret wiring metadata may appear.
var allowedTemplateEnvNames = map[string]bool{
	"OPENCLAW_GATEWAY_MODE": true,
	"OPENCLAW_GATEWAY_BIND": true,
	"OPENCLAW_CONFIG_PATH":  true,
	EnvOpenClawConfigB64:    true,
}

func validateTemplateEnvName(name string) error {
	if !allowedTemplateEnvNames[name] {
		return ateapiViolation(fmt.Sprintf("ActorTemplate env %q is not in the allowlist (env is snapshotted; deliver secrets via ADR-016.4)", name))
	}
	return nil
}

// validateLiveTemplate re-checks a server-held ActorTemplate against the same
// invariants actorTemplateToProto enforces: gvisor selection, a modelled
// snapshot fidelity, non-root/drop-ALL security, allowlisted env and modelled
// volumes. Any deviation fails closed.
func validateLiveTemplate(t *ateapi.ActorTemplate) error {
	if t.GetWorkerSelector().GetMatchLabels()[LabelSandboxClass] != GVisorSandboxClass {
		return capabilityErr("live actor template does not select gvisor worker pools", "recompile the template with substrate.Compile")
	}
	if _, err := fidelityFromProto(t.GetSnapshotConfig().GetPreferredFidelity()); err != nil {
		return err
	}
	if len(t.GetContainers()) == 0 {
		return ateapiViolation("live actor template has no containers")
	}
	for _, pc := range t.GetContainers() {
		caps := pc.GetSecurityContext().GetCapabilities()
		if !slices.Contains(caps.GetDrop(), "ALL") || len(caps.GetAdd()) != 0 {
			return ateapiViolation(fmt.Sprintf("live actor template container %q must drop ALL capabilities and add none", pc.GetName()))
		}
		if err := bootstrap.ValidateImageReference(pc.GetImage(), true); err != nil {
			return err
		}
		for _, e := range pc.GetEnv() {
			if err := validateTemplateEnvName(e.GetName()); err != nil {
				return err
			}
			if err := validateGoldenTemplateEnvVar(EnvVar{Name: e.GetName(), Value: e.GetValue()}); err != nil {
				return err
			}
		}
	}
	_, err := volumesFromProto(t)
	return err
}

// specOnly strips server-managed metadata and status for immutability checks.
func specOnly(t *ateapi.ActorTemplate) *ateapi.ActorTemplate {
	c := proto.Clone(t).(*ateapi.ActorTemplate)
	c.Metadata = &ateapi.ResourceMetadata{Atespace: t.GetMetadata().GetAtespace(), Name: t.GetMetadata().GetName()}
	c.Status = nil
	return c
}

// volumesFromProto reconstructs the KubeClaw volume list (name, kind, mount
// path of the first container) from a live ActorTemplate.
func volumesFromProto(t *ateapi.ActorTemplate) ([]ActorVolume, error) {
	mounts := map[string]string{}
	if cs := t.GetContainers(); len(cs) > 0 {
		for _, m := range cs[0].GetVolumeMounts() {
			mounts[m.GetName()] = m.GetMountPath()
		}
	}
	var out []ActorVolume
	for _, v := range t.GetVolumes() {
		av := ActorVolume{Name: v.GetName(), MountPath: mounts[v.GetName()]}
		switch {
		case v.GetDurableDir() != nil && v.GetExternal() == nil && v.GetImage() == nil && v.GetSystemInfo() == nil:
			av.Kind = VolumeKindDurableDir
		case v.GetExternal() != nil && v.GetDurableDir() == nil && v.GetImage() == nil && v.GetSystemInfo() == nil:
			av.Kind = VolumeKindExternal
			av.SizeBytes = v.GetExternal().GetTemplate().GetCapacityBytes()
			av.CSIDriverConfigName = v.GetExternal().GetTemplate().GetStorageClassName()
		default:
			return nil, ateapiViolation(fmt.Sprintf("ateapi ActorTemplate volume %q uses a source KubeClaw does not model", v.GetName()))
		}
		out = append(out, av)
	}
	return out, nil
}

func (c *GRPCSubstrateClient) getTemplate(ctx context.Context, atespace, name string) (*ateapi.ActorTemplate, error) {
	resp, err := c.ctl.GetActorTemplate(ctx, &ateapi.GetActorTemplateRequest{ActorTemplate: &ateapi.ObjectRef{Atespace: atespace, Name: name}})
	if err != nil {
		return nil, ateapiErr("get actor template", atespace, name, err)
	}
	if err := rejectUnknownFields(resp.ProtoReflect(), "ActorTemplate"); err != nil {
		return nil, err
	}
	if err := checkMeta(resp.GetMetadata(), "ActorTemplate", atespace, name); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *GRPCSubstrateClient) EnsureActorTemplate(ctx context.Context, spec ActorTemplate) (ActorTemplate, error) {
	if err := c.ready(); err != nil {
		return ActorTemplate{}, err
	}
	desired, err := actorTemplateToProto(spec)
	if err != nil {
		return ActorTemplate{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	resp, err := c.getTemplate(cctx, spec.Atespace, spec.Name)
	if errors.Is(err, backend.ErrNotFound) {
		var created *ateapi.ActorTemplate
		created, err = c.ctl.CreateActorTemplate(cctx, &ateapi.CreateActorTemplateRequest{ActorTemplate: desired})
		if status.Code(err) == codes.AlreadyExists {
			resp, err = c.getTemplate(cctx, spec.Atespace, spec.Name)
		} else if err != nil {
			return ActorTemplate{}, ateapiErr("create actor template", spec.Atespace, spec.Name, err)
		} else {
			if uerr := rejectUnknownFields(created.ProtoReflect(), "ActorTemplate"); uerr != nil {
				return ActorTemplate{}, uerr
			}
			if merr := checkMeta(created.GetMetadata(), "ActorTemplate", spec.Atespace, spec.Name); merr != nil {
				return ActorTemplate{}, merr
			}
			resp = created
		}
	}
	if err != nil {
		return ActorTemplate{}, err
	}
	// ActorTemplates are immutable; a same-named template with a different
	// spec is a conflict, never silently reused.
	if !proto.Equal(specOnly(resp), specOnly(desired)) {
		return ActorTemplate{}, codeErr(codes.AlreadyExists,
			fmt.Sprintf("actor template %s/%s is immutable and already exists with a different specification", spec.Atespace, spec.Name))
	}
	return spec.Clone(), nil
}

func (c *GRPCSubstrateClient) ListActorTemplates(ctx context.Context, atespace string) ([]ActorTemplate, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	if err := validName("atespace", atespace); err != nil {
		return nil, err
	}
	var out []ActorTemplate
	token := ""
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page >= maxAteapiListPages {
			return nil, ateapiErr("list actor templates", atespace, "*", status.Error(codes.ResourceExhausted, ""))
		}
		cctx, cancel := c.callCtx(ctx)
		resp, err := c.ctl.ListActorTemplates(cctx, &ateapi.ListActorTemplatesRequest{Atespace: atespace, Options: &ateapi.ListOptions{PageSize: 500, PageToken: token}})
		cancel()
		if err != nil {
			return nil, ateapiErr("list actor templates", atespace, "*", err)
		}
		if err := rejectUnknownFields(resp.ProtoReflect(), "ListActorTemplatesResponse"); err != nil {
			return nil, err
		}
		for _, t := range resp.GetActorTemplates() {
			if t.GetMetadata().GetAtespace() != atespace || t.GetMetadata().GetName() == "" {
				return nil, ateapiViolation(fmt.Sprintf("ateapi ListActorTemplates returned a template outside atespace %s", atespace))
			}
			out = append(out, ActorTemplate{Atespace: atespace, Name: t.GetMetadata().GetName()})
		}
		token = resp.GetNextPageToken()
		if token == "" {
			break
		}
		if seen[token] {
			return nil, ateapiErr("list actor templates", atespace, "*", status.Error(codes.DataLoss, ""))
		}
		seen[token] = true
	}
	slices.SortFunc(out, func(a, b ActorTemplate) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (c *GRPCSubstrateClient) DeleteActorTemplate(ctx context.Context, atespace, name string) error {
	if err := c.ready(); err != nil {
		return err
	}
	if err := validName("actor template", atespace, name); err != nil {
		return err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	if _, err := c.ctl.DeleteActorTemplate(cctx, &ateapi.DeleteActorTemplateRequest{ActorTemplate: &ateapi.ObjectRef{Atespace: atespace, Name: name}}); err != nil {
		return ateapiErr("delete actor template", atespace, name, err)
	}
	return nil
}

// ---- Actor ----

func stateFromProto(s ateapi.ActorState) (ActorState, error) {
	switch s {
	case ateapi.ActorState_ACTOR_STATE_RESUMING:
		return ActorStateResuming, nil
	case ateapi.ActorState_ACTOR_STATE_RUNNING:
		return ActorStateRunning, nil
	case ateapi.ActorState_ACTOR_STATE_SUSPENDING:
		return ActorStateSuspending, nil
	case ateapi.ActorState_ACTOR_STATE_SUSPENDED:
		return ActorStateSuspended, nil
	case ateapi.ActorState_ACTOR_STATE_CRASHED:
		return ActorStateFailed, nil
	case ateapi.ActorState_ACTOR_STATE_DELETING:
		return ActorStateDeleting, nil
	case ateapi.ActorState_ACTOR_STATE_REVERTING:
		// Reverting ends SUSPENDED; it is never treated as serving.
		return ActorStateSuspending, nil
	default:
		return "", ateapiViolation(fmt.Sprintf("ateapi returned unmodelled actor state %d", s))
	}
}

func actorEndpoint(atespace, name string) string {
	return fmt.Sprintf("https://atenet-router.%s.svc.cluster.local:8443/atespaces/%s/actors/%s", SubstrateNamespace, atespace, name)
}

// actorFromProto validates a live Actor and merges KubeClaw-only fields from
// the side table. Volumes always come from the live template.
func (c *GRPCSubstrateClient) actorFromProto(ctx context.Context, atespace, name string, p *ateapi.Actor) (Actor, error) {
	if p == nil {
		return Actor{}, ateapiViolation("ateapi returned no Actor")
	}
	if err := rejectUnknownFields(p.ProtoReflect(), "Actor"); err != nil {
		return Actor{}, err
	}
	if err := checkMeta(p.GetMetadata(), "Actor", atespace, name); err != nil {
		return Actor{}, err
	}
	tref := p.GetActorTemplate()
	if tref.GetAtespace() != atespace || strings.TrimSpace(tref.GetName()) == "" {
		return Actor{}, ateapiViolation(fmt.Sprintf("ateapi Actor %s/%s references a template outside its atespace", atespace, name))
	}
	if p.GetSourceTag() != nil {
		return Actor{}, ateapiViolation(fmt.Sprintf("ateapi Actor %s/%s was seeded from a tag KubeClaw did not request", atespace, name))
	}
	if p.GetStatus() == nil {
		return Actor{}, ateapiViolation(fmt.Sprintf("ateapi Actor %s/%s has no status", atespace, name))
	}
	st, err := stateFromProto(p.GetStatus().GetState())
	if err != nil {
		return Actor{}, err
	}
	tmpl, err := c.getTemplate(ctx, atespace, tref.GetName())
	if err != nil {
		return Actor{}, err
	}
	vols, err := volumesFromProto(tmpl)
	if err != nil {
		return Actor{}, err
	}

	c.mu.Lock()
	known, ok := c.known[actorKey(atespace, name)]
	c.mu.Unlock()
	out := Actor{}
	if ok {
		out = known.Clone()
		if out.TemplateName != tref.GetName() {
			// Someone else moved the Actor; KubeClaw-only fields are stale.
			out = Actor{}
		}
	}
	out.Atespace, out.Name = atespace, name
	out.UID = p.GetMetadata().GetUid()
	out.TemplateName = tref.GetName()
	out.State = st
	out.SandboxClass = GVisorSandboxClass
	out.Volumes = vols
	out.Endpoint = actorEndpoint(atespace, name)
	if wa := p.GetStatus().GetWorkerAssignment(); wa != nil {
		out.WorkerNamespace = wa.GetWorkerNamespace()
		out.WorkerPoolName = wa.GetWorkerPool()
		out.WorkerPod = wa.GetWorkerPod()
	}
	out.SnapshotCount = len(p.GetStatus().GetSnapshots())
	if cr := p.GetStatus().GetCrash(); cr != nil {
		out.Message = "actor crashed"
	}
	return out, nil
}

func (c *GRPCSubstrateClient) remember(a Actor) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.known[actorKey(a.Atespace, a.Name)] = a.Clone()
}

func (c *GRPCSubstrateClient) getActorRaw(ctx context.Context, atespace, name string) (*ateapi.Actor, error) {
	resp, err := c.ctl.GetActor(ctx, &ateapi.GetActorRequest{Actor: &ateapi.ObjectRef{Atespace: atespace, Name: name}})
	if err != nil {
		return nil, ateapiErr("get actor", atespace, name, err)
	}
	return resp, nil
}

func (c *GRPCSubstrateClient) GetActor(ctx context.Context, atespace, name string) (Actor, error) {
	if err := c.ready(); err != nil {
		return Actor{}, err
	}
	if err := validName("actor", atespace, name); err != nil {
		return Actor{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	raw, err := c.getActorRaw(cctx, atespace, name)
	if err != nil {
		return Actor{}, err
	}
	return c.actorFromProto(cctx, atespace, name, raw)
}

func (c *GRPCSubstrateClient) EnsureActor(ctx context.Context, spec Actor) (Actor, error) {
	if err := c.ready(); err != nil {
		return Actor{}, err
	}
	if err := validName("actor", spec.Atespace, spec.Name, spec.TemplateName); err != nil {
		return Actor{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	resp, err := c.ctl.CreateActor(cctx, &ateapi.CreateActorRequest{Actor: &ateapi.Actor{
		Metadata:      &ateapi.ResourceMetadata{Atespace: spec.Atespace, Name: spec.Name},
		ActorTemplate: &ateapi.ObjectRef{Atespace: spec.Atespace, Name: spec.TemplateName},
	}})
	if status.Code(err) == codes.AlreadyExists {
		resp, err = c.ctl.GetActor(cctx, &ateapi.GetActorRequest{Actor: &ateapi.ObjectRef{Atespace: spec.Atespace, Name: spec.Name}})
	}
	if err != nil {
		return Actor{}, ateapiErr("create actor", spec.Atespace, spec.Name, err)
	}
	if resp.GetActorTemplate().GetName() == spec.TemplateName {
		c.remember(spec)
	}
	return c.actorFromProto(cctx, spec.Atespace, spec.Name, resp)
}

func (c *GRPCSubstrateClient) UpdateActor(ctx context.Context, req UpdateActorRequest) (Actor, error) {
	if err := c.ready(); err != nil {
		return Actor{}, err
	}
	if err := validName("actor", req.Atespace, req.ActorName, req.TemplateName); err != nil {
		return Actor{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	raw, err := c.getActorRaw(cctx, req.Atespace, req.ActorName)
	if err != nil {
		return Actor{}, err
	}
	cur, err := c.actorFromProto(cctx, req.Atespace, req.ActorName, raw)
	if err != nil {
		return Actor{}, err
	}
	// ADR-011 / W0-P07: update only while suspended, with invariant volumes.
	if cur.State != ActorStateSuspended {
		return Actor{}, codeErr(codes.FailedPrecondition,
			fmt.Sprintf("UpdateActor %s/%s requires suspended state, got %s", req.Atespace, req.ActorName, cur.State))
	}
	if err := validateVolumeInvariance(cur.Volumes, req.Volumes); err != nil {
		return Actor{}, err
	}
	target, err := c.getTemplate(cctx, req.Atespace, req.TemplateName)
	if err != nil {
		return Actor{}, err
	}
	if err := validateLiveTemplate(target); err != nil {
		return Actor{}, err
	}
	tvols, err := volumesFromProto(target)
	if err != nil {
		return Actor{}, err
	}
	if err := validateVolumeInvariance(cur.Volumes, tvols); err != nil {
		return Actor{}, err
	}
	upd := &ateapi.Actor{
		Metadata: &ateapi.ResourceMetadata{
			Atespace: req.Atespace, Name: req.ActorName,
			Uid: raw.GetMetadata().GetUid(), Version: raw.GetMetadata().GetVersion(),
		},
		ActorTemplate:  &ateapi.ObjectRef{Atespace: req.Atespace, Name: req.TemplateName},
		WorkerSelector: raw.GetWorkerSelector(),
	}
	resp, err := c.ctl.UpdateActor(cctx, &ateapi.UpdateActorRequest{Actor: upd})
	if err != nil {
		return Actor{}, ateapiErr("update actor", req.Atespace, req.ActorName, err)
	}
	if resp.GetActorTemplate().GetName() != req.TemplateName {
		return Actor{}, ateapiViolation(fmt.Sprintf("ateapi UpdateActor %s/%s did not apply the requested template", req.Atespace, req.ActorName))
	}
	got, err := c.actorFromProto(cctx, req.Atespace, req.ActorName, resp)
	if err != nil {
		return Actor{}, err
	}
	if got.UID != cur.UID {
		return Actor{}, ateapiViolation(fmt.Sprintf("ateapi UpdateActor %s/%s returned a different Actor UID", req.Atespace, req.ActorName))
	}
	known := cur.Clone()
	known.TemplateName = req.TemplateName
	known.Generation = req.Generation
	known.Labels = maps.Clone(req.Labels)
	known.Annotations = maps.Clone(req.Annotations)
	known.OpenClawConfigJSON = slices.Clone(req.OpenClawConfigJSON)
	known.OpenClawConfigSHA256 = req.OpenClawConfigSHA256
	known.IngressAllowedSPIFFEIDs = slices.Clone(req.IngressAllowedSPIFFEIDs)
	c.remember(known)
	return c.actorFromProto(cctx, req.Atespace, req.ActorName, resp)
}

func durabilityToProto(m DurabilityMode) (ateapi.DurabilityMode, error) {
	switch m {
	case "", DurabilityModeUnspecified, DurabilityModeSynchronous:
		return ateapi.DurabilityMode_DURABILITY_MODE_SYNCHRONOUS, nil
	case DurabilityModeAsynchronous:
		return ateapi.DurabilityMode_DURABILITY_MODE_ASYNCHRONOUS, nil
	default:
		return 0, ateapiViolation(fmt.Sprintf("unsupported durability mode %q", m))
	}
}

func (c *GRPCSubstrateClient) SuspendActor(ctx context.Context, req SuspendRequest) (Actor, error) {
	if err := c.ready(); err != nil {
		return Actor{}, err
	}
	if err := validName("actor", req.Atespace, req.ActorName); err != nil {
		return Actor{}, err
	}
	mode, err := durabilityToProto(req.DurabilityMode)
	if err != nil {
		return Actor{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	resp, err := c.ctl.SuspendActor(cctx, &ateapi.SuspendActorRequest{
		Actor:   &ateapi.ObjectRef{Atespace: req.Atespace, Name: req.ActorName},
		Options: &ateapi.SuspendOptions{Mode: mode},
	})
	if err != nil {
		return Actor{}, ateapiErr("suspend actor", req.Atespace, req.ActorName, err)
	}
	if err := rejectUnknownFields(resp.ProtoReflect(), "SuspendActorResponse"); err != nil {
		return Actor{}, err
	}
	a, err := c.actorFromProto(cctx, req.Atespace, req.ActorName, resp.GetActor())
	if err != nil {
		return Actor{}, err
	}
	if req.DurabilityMode == "" || req.DurabilityMode == DurabilityModeUnspecified {
		a.LastDurabilityMode = DurabilityModeSynchronous
	} else {
		a.LastDurabilityMode = req.DurabilityMode
	}
	return a, nil
}

func (c *GRPCSubstrateClient) ResumeActor(ctx context.Context, atespace, name string) (Actor, error) {
	if err := c.ready(); err != nil {
		return Actor{}, err
	}
	if err := validName("actor", atespace, name); err != nil {
		return Actor{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	resp, err := c.ctl.ResumeActor(cctx, &ateapi.ResumeActorRequest{Actor: &ateapi.ObjectRef{Atespace: atespace, Name: name}})
	if err != nil {
		return Actor{}, ateapiErr("resume actor", atespace, name, err)
	}
	if err := rejectUnknownFields(resp.ProtoReflect(), "ResumeActorResponse"); err != nil {
		return Actor{}, err
	}
	return c.actorFromProto(cctx, atespace, name, resp.GetActor())
}

func (c *GRPCSubstrateClient) DeleteActor(ctx context.Context, atespace, name string) error {
	if err := c.ready(); err != nil {
		return err
	}
	if err := validName("actor", atespace, name); err != nil {
		return err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	if _, err := c.ctl.DeleteActor(cctx, &ateapi.DeleteActorRequest{Actor: &ateapi.ObjectRef{Atespace: atespace, Name: name}}); err != nil {
		return ateapiErr("delete actor", atespace, name, err)
	}
	c.mu.Lock()
	delete(c.known, actorKey(atespace, name))
	c.mu.Unlock()
	return nil
}

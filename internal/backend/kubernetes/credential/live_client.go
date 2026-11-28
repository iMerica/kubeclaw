package credential

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// DefaultLiveCallTimeout bounds each Kubernetes API call when the caller context has
// no earlier deadline.
const DefaultLiveCallTimeout = 15 * time.Second

// LabelDeliveryManaged marks per-workload delivery Secrets written by LiveClient.
const LabelDeliveryManaged = "kubeclaw.ai/credential-delivery-managed"

// DeliverySecretKeyAuthID and DeliverySecretKeyOpenClawConfig are the only keys a
// per-workload delivery Secret may carry.
const (
	DeliverySecretKeyAuthID         = "auth-id"
	DeliverySecretKeyOpenClawConfig = "openclaw.json"
)

// LiveClientConfig configures LiveClient.
type LiveClientConfig struct {
	// Kube is the client-go clientset. Required.
	Kube kubernetes.Interface
	// SubstrateNamespace hosts k8s-credential-provider-namespace-policy (default ate-system).
	SubstrateNamespace string
	// TenantSecretNamespaces is the explicit allowlist of dedicated tenant secret
	// namespaces in which LiveClient reads Secrets and manages credential-provider RBAC.
	// Required and never wildcarded; forbidden namespaces are rejected (C-05).
	TenantSecretNamespaces []string
	// GatewayNamespace is the isolated Model Gateway namespace (default
	// kubeclaw-model-gateway). VerifySecretKey may check existence there for
	// expose: gateway credentials; nothing else is ever done in it.
	GatewayNamespace string
	// CallTimeout bounds each API call (defaults to DefaultLiveCallTimeout).
	CallTimeout time.Duration
}

// LiveClient implements Client against the Kubernetes API with client-go.
//
// Least privilege (required RBAC for the KubeClaw controller ServiceAccount):
//   - secrets: get, in TenantSecretNamespaces and GatewayNamespace (VerifySecretKey); plus create,
//     delete, get on delivery Secrets in the same namespaces when delivery is used.
//   - roles, rolebindings (rbac.authorization.k8s.io): get, create, update, delete, in
//     TenantSecretNamespaces only. No list, no cluster scope.
//   - configmaps: get, create, update on resourceName
//     k8s-credential-provider-namespace-policy in SubstrateNamespace only.
//
// EgressPolicy methods always fail with ErrPolicyViolation: the network backend is the
// single EgressPolicy writer (W4-P10). New() already refuses
// UnsafeDirectEgressPolicyWrites with any non-fake client.
//
// Errors carry only the Kubernetes status reason, never server messages, Secret bytes
// or object contents.
type LiveClient struct {
	kube        kubernetes.Interface
	substrateNS string
	gatewayNS   string
	tenantNS    []string
	timeout     time.Duration

	mu sync.Mutex
	// policyRV is the resourceVersion observed by the last GetNamespacePolicy; Put
	// refuses to overwrite a newer version (optimistic concurrency, fail closed).
	policyRV   string
	policyRead bool
}

var _ Client = (*LiveClient)(nil)

// NewLiveClient validates cfg and returns a LiveClient. Typed-nil or missing clients,
// empty or forbidden tenant namespaces fail closed with ErrBackendUnavailable or
// ErrValidation.
func NewLiveClient(cfg LiveClientConfig) (*LiveClient, error) {
	if cfg.Kube == nil || isTypedNil(cfg.Kube) {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeBackendUnavailable,
			"live credential client requires a Kubernetes clientset", "configure LiveClientConfig.Kube", backend.ErrBackendUnavailable)
	}
	subNS := strings.TrimSpace(cfg.SubstrateNamespace)
	if subNS == "" {
		subNS = DefaultSubstrateNamespace
	}
	if err := ValidateNamespaceName("liveClient.substrateNamespace", subNS); err != nil {
		return nil, err
	}
	gwNS := strings.TrimSpace(cfg.GatewayNamespace)
	if gwNS == "" {
		gwNS = DefaultGatewayNamespace
	}
	if err := ValidateNamespaceName("liveClient.gatewayNamespace", gwNS); err != nil {
		return nil, err
	}
	if len(cfg.TenantSecretNamespaces) == 0 {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
			"live credential client requires an explicit tenant secret namespace allowlist",
			"set LiveClientConfig.TenantSecretNamespaces to dedicated tenant namespaces", intent.ErrValidation)
	}
	forbidden := map[string]bool{subNS: true, gwNS: true}
	for _, ns := range DefaultForbiddenNamespaces {
		forbidden[ns] = true
	}
	tenants := make([]string, 0, len(cfg.TenantSecretNamespaces))
	for _, raw := range cfg.TenantSecretNamespaces {
		ns := strings.TrimSpace(raw)
		if err := ValidateNamespaceName("liveClient.tenantSecretNamespaces", ns); err != nil {
			return nil, err
		}
		if forbidden[ns] || IsProtectedNamespace(ns) {
			return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-05 violation: %q cannot be a tenant secret namespace", ns),
				"use a dedicated per-tenant secret namespace", intent.ErrValidation)
		}
		if !slices.Contains(tenants, ns) {
			tenants = append(tenants, ns)
		}
	}
	slices.Sort(tenants)
	timeout := cfg.CallTimeout
	if timeout <= 0 {
		timeout = DefaultLiveCallTimeout
	}
	return &LiveClient{kube: cfg.Kube, substrateNS: subNS, gatewayNS: gwNS, tenantNS: tenants, timeout: timeout}, nil
}

func (c *LiveClient) callCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= c.timeout {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, c.timeout)
}

func (c *LiveClient) allowedTenant(ns string) bool { return slices.Contains(c.tenantNS, ns) }

// liveErr maps a client-go error to a sanitized backend error keeping only the reason.
func liveErr(op string, err error) error {
	if err == nil {
		return nil
	}
	reason := string(apierrors.ReasonForError(err))
	if reason == "" {
		reason = "Unknown"
	}
	switch {
	case apierrors.IsNotFound(err):
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeNotFound,
			fmt.Sprintf("%s: not found", op), "create the resource before binding credentials", backend.ErrNotFound)
	case apierrors.IsConflict(err), apierrors.IsAlreadyExists(err):
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeConflict,
			fmt.Sprintf("%s: conflict (%s)", op, reason), "retry credential reconciliation", backend.ErrConflict)
	case apierrors.IsForbidden(err), apierrors.IsUnauthorized(err):
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("%s: access denied (%s)", op, reason), "grant the KubeClaw controller the documented least-privilege RBAC", backend.ErrBackendUnavailable)
	case apierrors.IsInvalid(err), apierrors.IsBadRequest(err):
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: rejected by API server (%s)", op, reason), "verify credential configuration", intent.ErrValidation)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			fmt.Sprintf("%s: timed out", op), "retry credential reconciliation", backend.ErrTransient)
	}
	return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
		fmt.Sprintf("%s failed (%s)", op, reason), "retry credential reconciliation", backend.ErrTransient)
}

func policyErr(msg, remediation string) error {
	return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
		msg, remediation, backend.ErrPolicyViolation)
}

// VerifySecretKey checks that the Secret key exists and is non-empty. Secret bytes are
// never returned, logged or placed in errors.
func (c *LiveClient) VerifySecretKey(ctx context.Context, namespace, secretName, key string) error {
	if !c.allowedTenant(namespace) && namespace != c.gatewayNS {
		return policyErr(fmt.Sprintf("C-05 violation: namespace %q is not an allowed tenant secret namespace", namespace),
			"add the dedicated tenant namespace to LiveClientConfig.TenantSecretNamespaces")
	}
	if err := validateK8sSecretName("secretName", secretName); err != nil {
		return err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	s, err := c.kube.CoreV1().Secrets(namespace).Get(cctx, secretName, metav1.GetOptions{})
	if err != nil {
		return liveErr(fmt.Sprintf("get Kubernetes Secret %s/%s", namespace, secretName), err)
	}
	val, ok := s.Data[key]
	if !ok {
		if sv, sok := s.StringData[key]; sok {
			val, ok = []byte(sv), true
		}
	}
	if !ok {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeNotFound,
			fmt.Sprintf("key %q not found in Kubernetes Secret %s/%s", key, namespace, secretName),
			fmt.Sprintf("populate key %q in Secret %s/%s", key, namespace, secretName), backend.ErrNotFound)
	}
	if len(val) == 0 {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("key %q in Kubernetes Secret %s/%s is empty", key, namespace, secretName),
			fmt.Sprintf("populate a non-empty value for key %q in Secret %s/%s", key, namespace, secretName), intent.ErrValidation)
	}
	return nil
}

func singleWriterErr() error {
	return policyErr("live credential client never writes or reads EgressPolicy: the network backend is the single EgressPolicy writer",
		"share one network.ContributionRegistry between the credential and network backends")
}

// UpsertEgressPolicy is refused (single-writer contract).
func (c *LiveClient) UpsertEgressPolicy(context.Context, string, string, EgressPolicy) error {
	return singleWriterErr()
}

// GetEgressPolicy is refused (single-writer contract).
func (c *LiveClient) GetEgressPolicy(context.Context, string, string) (EgressPolicy, error) {
	return EgressPolicy{}, singleWriterErr()
}

// DeleteEgressPolicy is refused (single-writer contract; WithdrawAndRevoke owns revocation).
func (c *LiveClient) DeleteEgressPolicy(context.Context, string, string) error {
	return singleWriterErr()
}

// GetNamespacePolicy reads and strictly decodes the namespace-policy ConfigMap. A
// missing ConfigMap returns ErrNotFound; a present ConfigMap without the key, or with
// an empty value, is default-deny. Unknown YAML fields fail closed.
func (c *LiveClient) GetNamespacePolicy(ctx context.Context) (NamespacePolicyDocument, error) {
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	cm, err := c.kube.CoreV1().ConfigMaps(c.substrateNS).Get(cctx, NamespacePolicyConfigMapName, metav1.GetOptions{})
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		if apierrors.IsNotFound(err) {
			c.policyRV, c.policyRead = "", true
		}
		return NamespacePolicyDocument{}, liveErr("get k8s-credential-provider-namespace-policy", err)
	}
	doc, derr := decodeNamespacePolicy(cm.Data[NamespacePolicyConfigMapKey])
	if derr != nil {
		return NamespacePolicyDocument{}, derr
	}
	c.policyRV, c.policyRead = cm.ResourceVersion, true
	return doc, nil
}

func decodeNamespacePolicy(raw string) (NamespacePolicyDocument, error) {
	if strings.TrimSpace(raw) == "" {
		return NamespacePolicyDocument{Policies: []NamespacePolicyEntry{}}, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.KnownFields(true)
	var doc NamespacePolicyDocument
	if err := dec.Decode(&doc); err != nil {
		return NamespacePolicyDocument{}, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
			"k8s-credential-provider-namespace-policy is malformed or has unknown fields",
			"repair namespace-policy.yaml (only policies[].atespace and allowedNamespaces are allowed)", intent.ErrValidation)
	}
	if doc.Policies == nil {
		doc.Policies = []NamespacePolicyEntry{}
	}
	return doc, nil
}

// PutNamespacePolicy writes cm. It refuses a ConfigMap for any other name/namespace,
// a document that does not match cm, and an update without a preceding read or when
// the live resourceVersion changed since that read (fail closed, ErrConflict).
func (c *LiveClient) PutNamespacePolicy(ctx context.Context, cm *corev1.ConfigMap, doc NamespacePolicyDocument) error {
	if cm == nil {
		return policyErr("namespace-policy ConfigMap is nil", "build it with BuildNamespacePolicyConfigMap")
	}
	if cm.Name != NamespacePolicyConfigMapName || cm.Namespace != c.substrateNS {
		return policyErr(fmt.Sprintf("refusing to write ConfigMap %s/%s as the namespace policy", cm.Namespace, cm.Name),
			"write only ate-system/k8s-credential-provider-namespace-policy")
	}
	want, err := RenderNamespacePolicyYAML(doc)
	if err != nil {
		return policyErr("namespace policy document cannot be rendered", "verify the namespace policy document")
	}
	if cm.Data[NamespacePolicyConfigMapKey] != string(want) || len(cm.Data) != 1 || len(cm.BinaryData) != 0 {
		return policyErr("namespace-policy ConfigMap data does not match the audited document",
			"build it with BuildNamespacePolicyConfigMap")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.policyRead {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeConflict,
			"namespace policy write without a preceding read", "read the policy before writing it", backend.ErrConflict)
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	api := c.kube.CoreV1().ConfigMaps(c.substrateNS)
	live, err := api.Get(cctx, NamespacePolicyConfigMapName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if c.policyRV != "" {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeConflict,
				"namespace policy was deleted since it was read", "retry credential reconciliation", backend.ErrConflict)
		}
		obj := cm.DeepCopy()
		obj.ResourceVersion = ""
		created, cerr := api.Create(cctx, obj, metav1.CreateOptions{})
		if cerr != nil {
			c.policyRead = false
			return liveErr("create k8s-credential-provider-namespace-policy", cerr)
		}
		c.policyRV = created.ResourceVersion
		return nil
	case err != nil:
		return liveErr("get k8s-credential-provider-namespace-policy", err)
	}
	if live.ResourceVersion != c.policyRV {
		c.policyRead = false
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeConflict,
			"namespace policy changed since it was read", "retry credential reconciliation", backend.ErrConflict)
	}
	obj := live.DeepCopy()
	if obj.Labels == nil {
		obj.Labels = map[string]string{}
	}
	maps.Copy(obj.Labels, cm.Labels)
	if obj.Annotations == nil {
		obj.Annotations = map[string]string{}
	}
	maps.Copy(obj.Annotations, cm.Annotations)
	obj.Data = maps.Clone(cm.Data)
	obj.BinaryData = nil
	updated, uerr := api.Update(cctx, obj, metav1.UpdateOptions{})
	if uerr != nil {
		c.policyRead = false
		return liveErr("update k8s-credential-provider-namespace-policy", uerr)
	}
	c.policyRV = updated.ResourceVersion
	return nil
}

// rbacNameForKey returns the deterministic Role/RoleBinding name for workloadKey.
func rbacNameForKey(workloadKey string) (string, error) {
	ns, name, ok := strings.Cut(workloadKey, "\x00")
	if !ok || name == "" || strings.Contains(name, "\x00") {
		return "", policyErr("malformed workload key", "use CanonicalWorkloadKey")
	}
	return rbacNameForAtespace(AtespaceNameForRef(backend.WorkloadRef{Namespace: ns, Name: name})), nil
}

func isManaged(labels map[string]string) bool {
	return labels[LabelCredentialProviderManaged] == "true"
}

// UpsertRBAC reconciles the workload's Role and RoleBinding. Every object must use the
// workload's deterministic name, sit in an allowed tenant namespace and pass
// AuditCredentialProviderRBAC-equivalent shape checks. Unmanaged same-name objects are
// never overwritten. Same-name managed objects in other tenant namespaces are removed.
// An empty bundle deletes.
func (c *LiveClient) UpsertRBAC(ctx context.Context, workloadKey string, bundle CredentialRBACBundle) error {
	name, err := rbacNameForKey(workloadKey)
	if err != nil {
		return err
	}
	if len(bundle.Roles) == 0 && len(bundle.RoleBindings) == 0 {
		return c.DeleteRBAC(ctx, workloadKey)
	}
	if len(bundle.Roles) != 1 || len(bundle.RoleBindings) != 1 || bundle.Roles[0] == nil || bundle.RoleBindings[0] == nil {
		return policyErr("credential-provider RBAC bundle must hold exactly one Role and one RoleBinding",
			"build it with BuildCredentialProviderRBAC")
	}
	role, rb := bundle.Roles[0].DeepCopy(), bundle.RoleBindings[0].DeepCopy()
	ns := role.Namespace
	if role.Name != name || rb.Name != name || rb.Namespace != ns || rb.RoleRef.Name != name || rb.RoleRef.Kind != "Role" {
		return policyErr("credential-provider RBAC names do not match the workload", "build it with BuildCredentialProviderRBAC")
	}
	if !c.allowedTenant(ns) {
		return policyErr(fmt.Sprintf("C-05 violation: RBAC namespace %q is not an allowed tenant secret namespace", ns),
			"add the dedicated tenant namespace to LiveClientConfig.TenantSecretNamespaces")
	}
	if !isManaged(role.Labels) || !isManaged(rb.Labels) {
		return policyErr("credential-provider RBAC is missing the managed label", "build it with BuildCredentialProviderRBAC")
	}
	for _, rule := range role.Rules {
		if !slices.Equal(rule.APIGroups, []string{""}) || !slices.Equal(rule.Resources, []string{"secrets"}) ||
			!slices.Equal(rule.Verbs, []string{"get"}) || len(rule.ResourceNames) == 0 || slices.Contains(rule.ResourceNames, "*") {
			return policyErr("NT-13 RBAC violation: Role must grant only get on named secrets", "build it with BuildCredentialProviderRBAC")
		}
	}
	if len(rb.Subjects) != 1 || rb.Subjects[0].Kind != rbacv1.ServiceAccountKind ||
		rb.Subjects[0].Name != CredentialProviderServiceAccountName || rb.Subjects[0].Namespace != c.substrateNS {
		return policyErr("NT-13 RBAC violation: RoleBinding must bind only the k8s-credential-provider ServiceAccount",
			"build it with BuildCredentialProviderRBAC")
	}

	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	roles := c.kube.RbacV1().Roles(ns)
	if live, gerr := roles.Get(cctx, name, metav1.GetOptions{}); gerr == nil {
		if !isManaged(live.Labels) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeConflict,
				fmt.Sprintf("Role %s/%s exists and is not managed by KubeClaw", ns, name), "remove or rename the conflicting Role", backend.ErrConflict)
		}
		role.ResourceVersion = live.ResourceVersion
		if _, uerr := roles.Update(cctx, role, metav1.UpdateOptions{}); uerr != nil {
			return liveErr("update credential-provider Role", uerr)
		}
	} else if apierrors.IsNotFound(gerr) {
		role.ResourceVersion = ""
		if _, cerr := roles.Create(cctx, role, metav1.CreateOptions{}); cerr != nil {
			return liveErr("create credential-provider Role", cerr)
		}
	} else {
		return liveErr("get credential-provider Role", gerr)
	}

	rbs := c.kube.RbacV1().RoleBindings(ns)
	if live, gerr := rbs.Get(cctx, name, metav1.GetOptions{}); gerr == nil {
		if !isManaged(live.Labels) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeConflict,
				fmt.Sprintf("RoleBinding %s/%s exists and is not managed by KubeClaw", ns, name), "remove or rename the conflicting RoleBinding", backend.ErrConflict)
		}
		if live.RoleRef != rb.RoleRef {
			// roleRef is immutable: delete then create.
			if derr := rbs.Delete(cctx, name, metav1.DeleteOptions{}); derr != nil && !apierrors.IsNotFound(derr) {
				return liveErr("replace credential-provider RoleBinding", derr)
			}
			rb.ResourceVersion = ""
			if _, cerr := rbs.Create(cctx, rb, metav1.CreateOptions{}); cerr != nil {
				return liveErr("create credential-provider RoleBinding", cerr)
			}
		} else {
			rb.ResourceVersion = live.ResourceVersion
			if _, uerr := rbs.Update(cctx, rb, metav1.UpdateOptions{}); uerr != nil {
				return liveErr("update credential-provider RoleBinding", uerr)
			}
		}
	} else if apierrors.IsNotFound(gerr) {
		rb.ResourceVersion = ""
		if _, cerr := rbs.Create(cctx, rb, metav1.CreateOptions{}); cerr != nil {
			return liveErr("create credential-provider RoleBinding", cerr)
		}
	} else {
		return liveErr("get credential-provider RoleBinding", gerr)
	}

	for _, other := range c.tenantNS {
		if other == ns {
			continue
		}
		if err := c.deleteRBACIn(cctx, other, name); err != nil {
			return err
		}
	}
	return nil
}

// GetRBAC returns the managed Role/RoleBinding for workloadKey across the tenant
// allowlist (ErrNotFound if absent). More than one namespace holding them is a conflict.
func (c *LiveClient) GetRBAC(ctx context.Context, workloadKey string) (CredentialRBACBundle, error) {
	name, err := rbacNameForKey(workloadKey)
	if err != nil {
		return CredentialRBACBundle{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	var out CredentialRBACBundle
	for _, ns := range c.tenantNS {
		role, rerr := c.kube.RbacV1().Roles(ns).Get(cctx, name, metav1.GetOptions{})
		if rerr != nil && !apierrors.IsNotFound(rerr) {
			return CredentialRBACBundle{}, liveErr("get credential-provider Role", rerr)
		}
		rb, berr := c.kube.RbacV1().RoleBindings(ns).Get(cctx, name, metav1.GetOptions{})
		if berr != nil && !apierrors.IsNotFound(berr) {
			return CredentialRBACBundle{}, liveErr("get credential-provider RoleBinding", berr)
		}
		if rerr == nil && isManaged(role.Labels) {
			out.Roles = append(out.Roles, role)
		}
		if berr == nil && isManaged(rb.Labels) {
			out.RoleBindings = append(out.RoleBindings, rb)
		}
	}
	if len(out.Roles) == 0 && len(out.RoleBindings) == 0 {
		return CredentialRBACBundle{}, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeNotFound,
			"credential-provider RBAC not found", "bind credentials first", backend.ErrNotFound)
	}
	if len(out.Roles) > 1 || len(out.RoleBindings) > 1 {
		return CredentialRBACBundle{}, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeConflict,
			"credential-provider RBAC exists in more than one tenant namespace", "delete the stale RBAC", backend.ErrConflict)
	}
	return out, nil
}

// DeleteRBAC deletes the workload's managed Role/RoleBinding in every tenant namespace.
// Unmanaged same-name objects are left untouched.
func (c *LiveClient) DeleteRBAC(ctx context.Context, workloadKey string) error {
	name, err := rbacNameForKey(workloadKey)
	if err != nil {
		return err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	for _, ns := range c.tenantNS {
		if err := c.deleteRBACIn(cctx, ns, name); err != nil {
			return err
		}
	}
	return nil
}

func (c *LiveClient) deleteRBACIn(ctx context.Context, ns, name string) error {
	if rb, err := c.kube.RbacV1().RoleBindings(ns).Get(ctx, name, metav1.GetOptions{}); err == nil {
		if isManaged(rb.Labels) {
			if derr := c.kube.RbacV1().RoleBindings(ns).Delete(ctx, name, metav1.DeleteOptions{}); derr != nil && !apierrors.IsNotFound(derr) {
				return liveErr("delete credential-provider RoleBinding", derr)
			}
		}
	} else if !apierrors.IsNotFound(err) {
		return liveErr("get credential-provider RoleBinding", err)
	}
	if r, err := c.kube.RbacV1().Roles(ns).Get(ctx, name, metav1.GetOptions{}); err == nil {
		if isManaged(r.Labels) {
			if derr := c.kube.RbacV1().Roles(ns).Delete(ctx, name, metav1.DeleteOptions{}); derr != nil && !apierrors.IsNotFound(derr) {
				return liveErr("delete credential-provider Role", derr)
			}
		}
	} else if !apierrors.IsNotFound(err) {
		return liveErr("get credential-provider Role", err)
	}
	return nil
}

// WorkloadDelivery is the per-workload payload that ateapi v1.0.1 cannot carry:
// the per-actor auth ID and the rendered OpenClaw config. It is stored in an
// immutable per-workload Secret in a tenant namespace. It is never placed in Actor
// env, rootfs or durable volumes, so it is never captured by a snapshot.
type WorkloadDelivery struct {
	AuthID             string
	OpenClawConfigJSON []byte
}

// DeliverySecretName returns the deterministic delivery Secret name for ref.
func DeliverySecretName(ref backend.WorkloadRef) string {
	return joinDNSLabelSuffix("kc-delivery-"+sanitizeDNSLabel(ActorNameForRef(ref)), shortHash("delivery\x00"+CanonicalWorkloadKey(ref)), 63)
}

// DeliveryDigest returns the sha256 of a delivery payload (hex). It is the only
// representation of the payload that may appear in status or logs.
func DeliveryDigest(d WorkloadDelivery) string {
	h := sha256.New()
	h.Write([]byte(d.AuthID))
	h.Write([]byte{0})
	h.Write(d.OpenClawConfigJSON)
	return hex.EncodeToString(h.Sum(nil))
}

const annotationDeliveryDigest = "kubeclaw.ai/delivery-sha256"

// PutWorkloadDelivery writes the immutable delivery Secret for ref in namespace and
// returns its digest. An existing managed Secret with the same digest is a no-op; a
// different digest is replaced (delete + create, since the Secret is immutable). An
// unmanaged same-name Secret is a conflict.
func (c *LiveClient) PutWorkloadDelivery(ctx context.Context, namespace string, ref backend.WorkloadRef, d WorkloadDelivery) (string, error) {
	if !c.allowedTenant(namespace) {
		return "", policyErr(fmt.Sprintf("C-05 violation: namespace %q is not an allowed tenant secret namespace", namespace),
			"add the dedicated tenant namespace to LiveClientConfig.TenantSecretNamespaces")
	}
	if err := validateWorkloadRefParts(ref); err != nil {
		return "", err
	}
	if strings.TrimSpace(d.AuthID) == "" || len(d.OpenClawConfigJSON) == 0 {
		return "", policyErr("workload delivery requires an auth ID and an OpenClaw config", "render both before delivery")
	}
	digest := DeliveryDigest(d)
	name := DeliverySecretName(ref)
	immutable := true
	labels := buildCredentialLabels(AtespaceNameForRef(ref), nil)
	delete(labels, LabelCredentialProviderManaged)
	labels[LabelDeliveryManaged] = "true"
	obj := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels,
			Annotations: map[string]string{annotationDeliveryDigest: digest}},
		Type:      corev1.SecretTypeOpaque,
		Immutable: &immutable,
		Data: map[string][]byte{
			DeliverySecretKeyAuthID:         []byte(d.AuthID),
			DeliverySecretKeyOpenClawConfig: slices.Clone(d.OpenClawConfigJSON),
		},
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	api := c.kube.CoreV1().Secrets(namespace)
	live, err := api.Get(cctx, name, metav1.GetOptions{})
	switch {
	case err == nil:
		if live.Labels[LabelDeliveryManaged] != "true" {
			return "", backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeConflict,
				fmt.Sprintf("Secret %s/%s exists and is not a KubeClaw delivery Secret", namespace, name), "remove the conflicting Secret", backend.ErrConflict)
		}
		if live.Annotations[annotationDeliveryDigest] == digest {
			if !liveDeliveryMatches(live, digest) {
				return "", backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeConflict,
					fmt.Sprintf("Secret %s/%s claims the delivery digest but its contents do not match", namespace, name),
					"remove the tampered delivery Secret", backend.ErrConflict)
			}
			return digest, nil
		}
		if derr := api.Delete(cctx, name, metav1.DeleteOptions{}); derr != nil && !apierrors.IsNotFound(derr) {
			return "", liveErr("replace workload delivery Secret", derr)
		}
	case !apierrors.IsNotFound(err):
		return "", liveErr("get workload delivery Secret", err)
	}
	if _, cerr := api.Create(cctx, obj, metav1.CreateOptions{}); cerr != nil {
		return "", liveErr("create workload delivery Secret", cerr)
	}
	return digest, nil
}

// liveDeliveryMatches reports whether an existing Secret is a genuine immutable
// delivery with exactly the two delivery keys whose content hashes to digest.
func liveDeliveryMatches(live *corev1.Secret, digest string) bool {
	if live.Immutable == nil || !*live.Immutable || live.Type != corev1.SecretTypeOpaque || len(live.Data) != 2 || len(live.StringData) != 0 {
		return false
	}
	auth, okA := live.Data[DeliverySecretKeyAuthID]
	cfg, okC := live.Data[DeliverySecretKeyOpenClawConfig]
	if !okA || !okC {
		return false
	}
	got := DeliveryDigest(WorkloadDelivery{AuthID: string(auth), OpenClawConfigJSON: cfg})
	return subtle.ConstantTimeCompare([]byte(got), []byte(digest)) == 1
}

// DeleteWorkloadDelivery removes the managed delivery Secret for ref idempotently.
func (c *LiveClient) DeleteWorkloadDelivery(ctx context.Context, namespace string, ref backend.WorkloadRef) error {
	if !c.allowedTenant(namespace) {
		return policyErr(fmt.Sprintf("C-05 violation: namespace %q is not an allowed tenant secret namespace", namespace),
			"add the dedicated tenant namespace to LiveClientConfig.TenantSecretNamespaces")
	}
	if err := validateWorkloadRefParts(ref); err != nil {
		return err
	}
	name := DeliverySecretName(ref)
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	api := c.kube.CoreV1().Secrets(namespace)
	live, err := api.Get(cctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return liveErr("get workload delivery Secret", err)
	}
	if live.Labels[LabelDeliveryManaged] != "true" {
		return nil
	}
	if derr := api.Delete(cctx, name, metav1.DeleteOptions{}); derr != nil && !apierrors.IsNotFound(derr) {
		return liveErr("delete workload delivery Secret", derr)
	}
	return nil
}

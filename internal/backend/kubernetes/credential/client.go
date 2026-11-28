package credential

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Client abstracts Kubernetes Secret existence checks, Agent Substrate ateapi/v1
// EgressPolicy reconciliation, k8s-credential-provider-namespace-policy ConfigMap updates,
// and least-privilege credential-provider RBAC reconciliation.
//
// Security invariant: VerifySecretKey MUST NEVER return secret bytes or include secret
// values in error strings; plaintext secret values remain strictly in Kubernetes Secrets
// resolved at request time by k8s-credential-provider or the isolated Model Gateway.
type Client interface {
	// VerifySecretKey verifies that Secret namespace/secretName exists and contains a
	// non-empty key without returning secret material.
	VerifySecretKey(ctx context.Context, namespace, secretName, key string) error

	// UpsertEgressPolicy creates or replaces the ateapi/v1 EgressPolicy for atespace/actor.
	UpsertEgressPolicy(ctx context.Context, atespace, actor string, policy EgressPolicy) error

	// GetEgressPolicy retrieves the ateapi/v1 EgressPolicy for atespace/actor (ErrNotFound if absent).
	GetEgressPolicy(ctx context.Context, atespace, actor string) (EgressPolicy, error)

	// DeleteEgressPolicy deletes the ateapi/v1 EgressPolicy for atespace/actor idempotently.
	DeleteEgressPolicy(ctx context.Context, atespace, actor string) error

	// GetNamespacePolicy reads the current k8s-credential-provider-namespace-policy document.
	GetNamespacePolicy(ctx context.Context) (NamespacePolicyDocument, error)

	// PutNamespacePolicy atomically writes the k8s-credential-provider-namespace-policy ConfigMap.
	PutNamespacePolicy(ctx context.Context, cm *corev1.ConfigMap, doc NamespacePolicyDocument) error

	// UpsertRBAC reconciles the workload-scoped least-privilege Role and RoleBinding.
	UpsertRBAC(ctx context.Context, workloadKey string, bundle CredentialRBACBundle) error

	// GetRBAC returns the live workload-scoped RBAC bundle (ErrNotFound if absent). Used to
	// snapshot prior state so failed binds roll back to it exactly.
	GetRBAC(ctx context.Context, workloadKey string) (CredentialRBACBundle, error)

	// DeleteRBAC deletes the workload-scoped credential-provider RBAC idempotently.
	DeleteRBAC(ctx context.Context, workloadKey string) error
}

// FakeClientFaults injects deterministic failures into FakeClient for fail-closed testing.
type FakeClientFaults struct {
	VerifySecretErr       error
	UpsertEgressPolicyErr error
	DeleteEgressPolicyErr error
	GetNamespacePolicyErr error
	PutNamespacePolicyErr error
	UpsertRBACErr         error
	GetRBACErr            error
	DeleteRBACErr         error
	ProviderUnavailable   bool
}

// OutboundRequest models an outbound HTTP/HTTPS request emitted by an OpenClaw Actor
// toward atenet-egress for in-memory NT-08 & W0-P10 §3.4 verification.
type OutboundRequest struct {
	Atespace string
	Actor    string
	Protocol string // "http" or "https"
	Host     string
	Port     int32
	Headers  map[string]string
}

// OutboundResult captures the fail-closed decision and forwarded upstream headers
// produced by FakeClient.EvaluateOutboundRequest (simulating atenet-egress + k8s-credential-provider).
type OutboundResult struct {
	StatusCode      int
	Forwarded       bool
	ErrorCode       string
	Message         string
	UpstreamHeaders map[string]string
}

// FakeClient is a thread-safe in-memory implementation of Client that also faithfully
// simulates atenet-egress + k8s-credential-provider runtime evaluation (default-deny
// namespace policy, RBAC check, rankExact > rankWildcard matching, no unsolicited header
// injection, and 403/503 fail-closed without forwarding).
type FakeClient struct {
	mu sync.RWMutex

	substrateNS string
	saName      string
	faults      FakeClientFaults

	secrets           map[string]map[string]map[string][]byte // ns -> secret -> key -> bytes
	egressPolicies    map[string]EgressPolicy                 // atespace/actor -> policy
	namespacePolicy   NamespacePolicyDocument
	namespacePolicyCM *corev1.ConfigMap
	rbacBundles       map[string]CredentialRBACBundle // workloadKey -> bundle
}

var _ Client = (*FakeClient)(nil)

// inMemoryCredentialClient marks the in-package test fake (and test wrappers that
// embed it). Any other Client is treated as live.
type inMemoryCredentialClient interface{ inMemoryCredentialClient() }

func (*FakeClient) inMemoryCredentialClient() {}

// NewFakeClient creates an initialized in-memory FakeClient starting in default-deny
// (`policies: []`) state.
func NewFakeClient() *FakeClient {
	return &FakeClient{
		substrateNS:     DefaultSubstrateNamespace,
		saName:          CredentialProviderServiceAccountName,
		secrets:         make(map[string]map[string]map[string][]byte),
		egressPolicies:  make(map[string]EgressPolicy),
		namespacePolicy: NamespacePolicyDocument{Policies: []NamespacePolicyEntry{}},
		rbacBundles:     make(map[string]CredentialRBACBundle),
	}
}

// SetFaults configures fault injection hooks on FakeClient.
func (f *FakeClient) SetFaults(faults FakeClientFaults) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults = faults
}

// SeedSecret stores a Kubernetes Secret key in memory for validation and runtime simulation.
func (f *FakeClient) SeedSecret(namespace, secretName, key, value string) *FakeClient {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secrets[namespace] == nil {
		f.secrets[namespace] = make(map[string]map[string][]byte)
	}
	if f.secrets[namespace][secretName] == nil {
		f.secrets[namespace][secretName] = make(map[string][]byte)
	}
	f.secrets[namespace][secretName][key] = []byte(value)
	return f
}

// DeleteSecretKey removes a single key from an in-memory Secret (for missing-key fail-closed tests).
func (f *FakeClient) DeleteSecretKey(namespace, secretName, key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secrets[namespace] != nil && f.secrets[namespace][secretName] != nil {
		delete(f.secrets[namespace][secretName], key)
	}
}

// VerifySecretKey checks existence and non-emptiness without returning secret bytes.
func (f *FakeClient) VerifySecretKey(ctx context.Context, namespace, secretName, key string) error {
	if err := ctx.Err(); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled while verifying Kubernetes Secret", "retry secret verification", err)
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.faults.VerifySecretErr != nil {
		return f.faults.VerifySecretErr
	}

	nsSecrets, ok := f.secrets[namespace]
	if !ok {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("Kubernetes Secret %s/%s not found", namespace, secretName),
			fmt.Sprintf("create Secret %q in namespace %q before binding credentials", secretName, namespace),
			backend.ErrNotFound,
		)
	}
	secData, ok := nsSecrets[secretName]
	if !ok {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("Kubernetes Secret %s/%s not found", namespace, secretName),
			fmt.Sprintf("create Secret %q in namespace %q before binding credentials", secretName, namespace),
			backend.ErrNotFound,
		)
	}
	val, ok := secData[key]
	if !ok {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("key %q not found in Kubernetes Secret %s/%s", key, namespace, secretName),
			fmt.Sprintf("populate key %q in Secret %s/%s", key, namespace, secretName),
			backend.ErrNotFound,
		)
	}
	if len(val) == 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("key %q in Kubernetes Secret %s/%s is empty", key, namespace, secretName),
			fmt.Sprintf("populate a non-empty value for key %q in Secret %s/%s", key, namespace, secretName),
			intent.ErrValidation,
		)
	}
	return nil
}

// UpsertEgressPolicy stores a deep copy of policy under atespace/actor.
func (f *FakeClient) UpsertEgressPolicy(ctx context.Context, atespace, actor string, policy EgressPolicy) error {
	if err := ctx.Err(); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled while updating EgressPolicy", "retry credential reconciliation", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.faults.UpsertEgressPolicyErr != nil {
		return f.faults.UpsertEgressPolicyErr
	}
	f.egressPolicies[atespace+"/"+actor] = policy.Clone()
	return nil
}

// GetEgressPolicy returns a deep copy of the stored EgressPolicy for atespace/actor.
func (f *FakeClient) GetEgressPolicy(ctx context.Context, atespace, actor string) (EgressPolicy, error) {
	if err := ctx.Err(); err != nil {
		return EgressPolicy{}, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled while reading EgressPolicy", "retry operation", err)
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.egressPolicies[atespace+"/"+actor]
	if !ok {
		return EgressPolicy{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("EgressPolicy for %s/%s not found", atespace, actor),
			"bind credentials before querying EgressPolicy",
			backend.ErrNotFound,
		)
	}
	return p.Clone(), nil
}

// DeleteEgressPolicy deletes the EgressPolicy for atespace/actor idempotently.
func (f *FakeClient) DeleteEgressPolicy(ctx context.Context, atespace, actor string) error {
	if err := ctx.Err(); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled while deleting EgressPolicy", "retry cleanup", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.faults.DeleteEgressPolicyErr != nil {
		return f.faults.DeleteEgressPolicyErr
	}
	delete(f.egressPolicies, atespace+"/"+actor)
	return nil
}

// GetNamespacePolicy returns a deep copy of the current k8s-credential-provider-namespace-policy document.
func (f *FakeClient) GetNamespacePolicy(ctx context.Context) (NamespacePolicyDocument, error) {
	if err := ctx.Err(); err != nil {
		return NamespacePolicyDocument{}, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled while reading namespace policy", "retry operation", err)
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.faults.GetNamespacePolicyErr != nil {
		return NamespacePolicyDocument{}, f.faults.GetNamespacePolicyErr
	}
	return f.namespacePolicy.Clone(), nil
}

// PutNamespacePolicy atomically replaces the in-memory namespace-policy document and ConfigMap.
func (f *FakeClient) PutNamespacePolicy(ctx context.Context, cm *corev1.ConfigMap, doc NamespacePolicyDocument) error {
	if err := ctx.Err(); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled while writing namespace policy", "retry operation", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.faults.PutNamespacePolicyErr != nil {
		return f.faults.PutNamespacePolicyErr
	}
	f.namespacePolicy = doc.Clone()
	if cm != nil {
		f.namespacePolicyCM = cm.DeepCopy()
	}
	return nil
}

// NamespacePolicyConfigMap returns a deep copy of the latest written ConfigMap.
func (f *FakeClient) NamespacePolicyConfigMap() *corev1.ConfigMap {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.namespacePolicyCM == nil {
		return nil
	}
	return f.namespacePolicyCM.DeepCopy()
}

// UpsertRBAC stores a deep copy of the workload's least-privilege RBAC bundle.
func (f *FakeClient) UpsertRBAC(ctx context.Context, workloadKey string, bundle CredentialRBACBundle) error {
	if err := ctx.Err(); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled while reconciling RBAC", "retry operation", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.faults.UpsertRBACErr != nil {
		return f.faults.UpsertRBACErr
	}
	if len(bundle.Roles) == 0 && len(bundle.RoleBindings) == 0 {
		delete(f.rbacBundles, workloadKey)
		return nil
	}
	f.rbacBundles[workloadKey] = bundle.Clone()
	return nil
}

// GetRBAC returns a deep copy of the stored workload RBAC bundle (ErrNotFound if absent).
func (f *FakeClient) GetRBAC(ctx context.Context, workloadKey string) (CredentialRBACBundle, error) {
	if err := ctx.Err(); err != nil {
		return CredentialRBACBundle{}, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled while reading RBAC", "retry operation", err)
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.faults.GetRBACErr != nil {
		return CredentialRBACBundle{}, f.faults.GetRBACErr
	}
	bundle, ok := f.rbacBundles[workloadKey]
	if !ok {
		return CredentialRBACBundle{}, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeNotFound,
			fmt.Sprintf("credential-provider RBAC for %q not found", workloadKey), "bind credentials first", backend.ErrNotFound)
	}
	return bundle.Clone(), nil
}

// DeleteRBAC deletes workload-scoped RBAC idempotently.
func (f *FakeClient) DeleteRBAC(ctx context.Context, workloadKey string) error {
	if err := ctx.Err(); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled while deleting RBAC", "retry cleanup", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.faults.DeleteRBACErr != nil {
		return f.faults.DeleteRBACErr
	}
	delete(f.rbacBundles, workloadKey)
	return nil
}

// RBACSnapshot returns a defensive copy of all stored workload RBAC bundles.
func (f *FakeClient) RBACSnapshot() map[string]CredentialRBACBundle {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make(map[string]CredentialRBACBundle, len(f.rbacBundles))
	for k, v := range f.rbacBundles {
		out[k] = v.Clone()
	}
	return out
}

// EgressPolicyCount returns the number of stored EgressPolicies.
func (f *FakeClient) EgressPolicyCount() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.egressPolicies)
}

// EvaluateOutboundRequest simulates Agent Substrate's atenet-egress + k8s-credential-provider
// data path for executable NT-08 and W0-P10 §3.4 verification:
// - Default-deny if no EgressPolicy or no matching rule (403, Forwarded=false).
// - Exact hostname match beats single-label wildcard match (rankExact > rankWildcard).
// - Unsolicited headers are NEVER injected when the client did not send the target header.
// - Unauthorized namespace, missing RBAC, or missing/empty Secret key fails closed (403, Forwarded=false).
// - Provider unavailable fails closed (503, Forwarded=false) without forwarding placeholders.
// - Non-matching allowed hosts receive the request with the original placeholder untouched.
func (f *FakeClient) EvaluateOutboundRequest(req OutboundRequest) OutboundResult {
	f.mu.RLock()
	defer f.mu.RUnlock()

	policy, ok := f.egressPolicies[req.Atespace+"/"+req.Actor]
	if !ok || len(policy.Rules) == 0 {
		return OutboundResult{
			StatusCode: http.StatusForbidden,
			Forwarded:  false,
			ErrorCode:  "EgressDenied",
			Message:    "egress denied: actor has no egress policy",
		}
	}

	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	host := strings.ToLower(strings.TrimSpace(req.Host))
	port := req.Port
	if port == 0 {
		if proto == "https" {
			port = 443
		} else if proto == "http" {
			port = 80
		}
	}

	// Match rule with Agent Substrate precedence: exact match (rank 2) beats wildcard (rank 1).
	var matchedEffects *HttpRuleEffects
	bestRank := 0
	for _, rule := range policy.Rules {
		var hostnames []string
		var ports *Ports
		var effects *HttpRuleEffects
		switch {
		case proto == "https" && rule.HTTPS != nil:
			hostnames = rule.HTTPS.Hostnames
			ports = rule.HTTPS.Ports
			effects = rule.HTTPS.Effects
		case proto == "http" && rule.HTTP != nil:
			hostnames = rule.HTTP.Hostnames
			ports = rule.HTTP.Ports
			effects = rule.HTTP.Effects
		default:
			continue
		}
		if ports != nil && len(ports.Numbers) > 0 && !slices.Contains(ports.Numbers, port) {
			continue
		}
		for _, pattern := range hostnames {
			rank := matchHostnameRank(pattern, host)
			if rank > bestRank {
				bestRank = rank
				matchedEffects = effects
			}
		}
	}

	if bestRank == 0 {
		return OutboundResult{
			StatusCode: http.StatusForbidden,
			Forwarded:  false,
			ErrorCode:  "EgressDenied",
			Message:    fmt.Sprintf("egress denied: %s://%s:%d not permitted by EgressPolicy", proto, host, port),
		}
	}

	outHeaders := make(map[string]string, len(req.Headers))
	maps.Copy(outHeaders, req.Headers)

	if matchedEffects != nil && len(matchedEffects.ReplaceHeaders) > 0 {
		allBundles := make([]CredentialRBACBundle, 0, len(f.rbacBundles))
		for _, b := range f.rbacBundles {
			allBundles = append(allBundles, b)
		}

		for _, rh := range matchedEffects.ReplaceHeaders {
			existingKey, present := findHeaderKeyCaseInsensitive(outHeaders, rh.Header)
			if !present {
				// W0-P10 §3.4: No unsolicited header injection when placeholder header is absent.
				continue
			}

			if f.faults.ProviderUnavailable {
				return OutboundResult{
					StatusCode: http.StatusServiceUnavailable,
					Forwarded:  false,
					ErrorCode:  "Unavailable",
					Message:    "k8s-credential-provider unavailable (fail-closed, request not forwarded)",
				}
			}

			ns, secretName, secretKey, err := ParseCredentialURI(rh.CredentialURI)
			if err != nil {
				return OutboundResult{
					StatusCode: http.StatusForbidden,
					Forwarded:  false,
					ErrorCode:  "InvalidArgument",
					Message:    "malformed credentialUri (fail-closed)",
				}
			}

			// Enforce k8s-credential-provider-namespace-policy default-deny authorization.
			if !f.isNamespaceAuthorizedLocked(req.Atespace, ns) {
				return OutboundResult{
					StatusCode: http.StatusForbidden,
					Forwarded:  false,
					ErrorCode:  "PermissionDenied",
					Message:    fmt.Sprintf("PermissionDenied: atespace %q is not permitted to resolve secrets in namespace %q", req.Atespace, ns),
				}
			}

			// Enforce least-privilege RBAC defense-in-depth on exact Secret name.
			if !RBACGrantsSecretGet(allBundles, f.substrateNS, f.saName, ns, secretName) {
				return OutboundResult{
					StatusCode: http.StatusForbidden,
					Forwarded:  false,
					ErrorCode:  "PermissionDenied",
					Message:    fmt.Sprintf("RBAC denied: k8s-credential-provider lacks get permission on secret %s/%s", ns, secretName),
				}
			}

			// Resolve Secret key fail-closed without forwarding if missing/empty.
			nsSecrets := f.secrets[ns]
			if nsSecrets == nil || nsSecrets[secretName] == nil {
				return OutboundResult{
					StatusCode: http.StatusForbidden,
					Forwarded:  false,
					ErrorCode:  "NotFound",
					Message:    fmt.Sprintf("NotFound: secret %s/%s not present", ns, secretName),
				}
			}
			val, ok := nsSecrets[secretName][secretKey]
			if !ok || len(val) == 0 {
				return OutboundResult{
					StatusCode: http.StatusForbidden,
					Forwarded:  false,
					ErrorCode:  "NotFound",
					Message:    fmt.Sprintf("NotFound: key %q not present in secret %s/%s", secretKey, ns, secretName),
				}
			}

			// Replace the header value with prefix + real secret strictly in the egress dataplane.
			delete(outHeaders, existingKey)
			outHeaders[rh.Header] = rh.Prefix + string(val)
		}
	}

	return OutboundResult{
		StatusCode:      http.StatusOK,
		Forwarded:       true,
		UpstreamHeaders: outHeaders,
	}
}

func (f *FakeClient) isNamespaceAuthorizedLocked(atespace, namespace string) bool {
	for _, entry := range f.namespacePolicy.Policies {
		if entry.Atespace == atespace && slices.Contains(entry.AllowedNamespaces, namespace) {
			return true
		}
	}
	return false
}

func matchHostnameRank(pattern, host string) int {
	if pattern == host {
		return 2 // rankExact
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*")
		if strings.HasSuffix(host, suffix) {
			left := strings.TrimSuffix(host, suffix)
			if left != "" && !strings.Contains(left, ".") {
				return 1 // rankWildcard (single leftmost label only)
			}
		}
	}
	return 0
}

func findHeaderKeyCaseInsensitive(headers map[string]string, target string) (string, bool) {
	for k := range headers {
		if strings.EqualFold(k, target) {
			return k, true
		}
	}
	return "", false
}

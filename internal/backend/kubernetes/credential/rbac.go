package credential

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// RBACOptions configures least-privilege Role and RoleBinding generation for
// Agent Substrate's k8s-credential-provider (C-05 / C-10 / NT-13).
type RBACOptions struct {
	Atespace                  string
	SecretNamespace           string
	SecretNames               []string
	SubstrateNamespace        string
	CredentialProviderSA      string
	OwnershipLabels           map[string]string
	ForbiddenNamespaces       map[string]bool
	GatewayNamespace          string
	GatewaySecretNames        []string
}

// RBACAuditInput supplies Kubernetes RBAC objects to AuditRBAC for static
// least-privilege verification (C-05, C-10, NT-13).
type RBACAuditInput struct {
	Roles                []*rbacv1.Role
	RoleBindings         []*rbacv1.RoleBinding
	ClusterRoles         []*rbacv1.ClusterRole
	ClusterRoleBindings  []*rbacv1.ClusterRoleBinding
	GatewayNamespace     string
	SubstrateNamespace   string
	ControllerNamespace  string
	CredentialProviderSA string
	ForbiddenNamespaces  []string
	GatewaySecretNames   []string
	Canaries             []string
}

// BuildCredentialProviderRBAC generates a least-privilege namespaced Role and RoleBinding
// granting k8s-credential-provider `get` permission ONLY on the exact declared mediated
// Secret names in the dedicated tenant secret namespace.
//
// If SecretNames is empty (e.g., workload has only expose: gateway or zero mediated credentials),
// an empty CredentialRBACBundle is returned so zero unnecessary RBAC is created.
func BuildCredentialProviderRBAC(opts RBACOptions) (CredentialRBACBundle, error) {
	if len(opts.SecretNames) == 0 {
		return CredentialRBACBundle{}, nil
	}

	subNS := strings.TrimSpace(opts.SubstrateNamespace)
	if subNS == "" {
		subNS = DefaultSubstrateNamespace
	}
	saName := strings.TrimSpace(opts.CredentialProviderSA)
	if saName == "" {
		saName = CredentialProviderServiceAccountName
	}
	gwNS := strings.TrimSpace(opts.GatewayNamespace)
	if gwNS == "" {
		gwNS = DefaultGatewayNamespace
	}

	forbidden := opts.ForbiddenNamespaces
	if len(forbidden) == 0 {
		forbidden = buildForbiddenNamespaceSet(Config{
			GatewayNamespace:   gwNS,
			SubstrateNamespace: subNS,
		})
	}
	if err := validateTenantSecretNamespace(opts.SecretNamespace, forbidden, gwNS); err != nil {
		return CredentialRBACBundle{}, err
	}

	// Deduplicate, validate, and deterministically sort Secret names.
	seen := make(map[string]struct{}, len(opts.SecretNames))
	names := make([]string, 0, len(opts.SecretNames))
	for _, s := range opts.SecretNames {
		if err := validateK8sSecretName("rbac.resourceNames", s); err != nil {
			return CredentialRBACBundle{}, err
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		names = append(names, s)
	}
	sort.Strings(names)

	roleName := rbacNameForAtespace(opts.Atespace)
	labels := buildCredentialLabels(opts.Atespace, opts.OwnershipLabels)

	role := &rbacv1.Role{
		TypeMeta: metav1.TypeMeta{
			APIVersion: rbacv1.SchemeGroupVersion.String(),
			Kind:       "Role",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      roleName,
			Namespace: opts.SecretNamespace,
			Labels:    maps.Clone(labels),
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups:     []string{""},
				Resources:     []string{"secrets"},
				ResourceNames: names,
				Verbs:         []string{"get"},
			},
		},
	}

	binding := &rbacv1.RoleBinding{
		TypeMeta: metav1.TypeMeta{
			APIVersion: rbacv1.SchemeGroupVersion.String(),
			Kind:       "RoleBinding",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      roleName,
			Namespace: opts.SecretNamespace,
			Labels:    maps.Clone(labels),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "Role",
			Name:     roleName,
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      rbacv1.ServiceAccountKind,
				Name:      saName,
				Namespace: subNS,
			},
		},
	}

	bundle := CredentialRBACBundle{
		Roles:        []*rbacv1.Role{role},
		RoleBindings: []*rbacv1.RoleBinding{binding},
	}

	var forbiddenList []string
	for ns := range forbidden {
		forbiddenList = append(forbiddenList, ns)
	}
	sort.Strings(forbiddenList)

	if err := AuditRBAC(RBACAuditInput{
		Roles:                bundle.Roles,
		RoleBindings:         bundle.RoleBindings,
		SubstrateNamespace:   subNS,
		CredentialProviderSA: saName,
		ForbiddenNamespaces:  forbiddenList,
		GatewaySecretNames:   opts.GatewaySecretNames,
	}); err != nil {
		return CredentialRBACBundle{}, err
	}

	return bundle, nil
}

// AuditRBAC statically validates credential-provider RBAC manifests fail-closed (C-05, C-10, NT-13):
// - Zero ClusterRoles or ClusterRoleBindings (zero cluster-admin or cluster-wide secret access).
// - Zero references to "cluster-admin".
// - Zero Roles/RoleBindings in forbidden namespaces (kubeclaw-model-gateway, kube-system, ate-system,
//   kubeclaw-system, kube-public, kube-node-lease, default, or custom forbidden namespaces).
// - Zero wildcards ("*") in apiGroups, resources, verbs, resourceNames, or nonResourceURLs.
// - Strictly apiGroups=[""], resources=["secrets"], verbs=["get"], and non-empty explicit resourceNames.
// - RoleBindings must reference a namespaced Role in the same namespace and bind strictly to
//   ServiceAccount ate-system/k8s-credential-provider.
// - Zero expose: gateway secret names in resourceNames, and zero secret canaries in serialized manifests.
func AuditRBAC(in RBACAuditInput) error {
	gwNS := strings.TrimSpace(in.GatewayNamespace)
	if gwNS == "" {
		gwNS = DefaultGatewayNamespace
	}
	subNS := strings.TrimSpace(in.SubstrateNamespace)
	if subNS == "" {
		subNS = DefaultSubstrateNamespace
	}
	ctrlNS := strings.TrimSpace(in.ControllerNamespace)
	if ctrlNS == "" {
		ctrlNS = DefaultControllerNamespace
	}
	saName := strings.TrimSpace(in.CredentialProviderSA)
	if saName == "" {
		saName = CredentialProviderServiceAccountName
	}

	forbidden := buildForbiddenNamespaceSet(Config{
		GatewayNamespace:    gwNS,
		SubstrateNamespace:  subNS,
		ControllerNamespace: ctrlNS,
		ForbiddenNamespaces: in.ForbiddenNamespaces,
	})

	gatewaySecrets := make(map[string]bool, len(in.GatewaySecretNames))
	for _, s := range in.GatewaySecretNames {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			gatewaySecrets[trimmed] = true
		}
	}

	// 1. Forbid ANY ClusterRole or ClusterRoleBinding (zero cluster-admin / cluster-wide secret read).
	if len(in.ClusterRoles) > 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-05/C-10/NT-13 RBAC violation: %d ClusterRole(s) detected; k8s-credential-provider must use namespaced Roles only (zero cluster-admin / cluster-scoped RBAC)", len(in.ClusterRoles)),
			"replace ClusterRole with namespaced Role scoped strictly to dedicated tenant secret namespaces and explicit resourceNames",
			backend.ErrPolicyViolation,
		)
	}
	if len(in.ClusterRoleBindings) > 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-05/C-10/NT-13 RBAC violation: %d ClusterRoleBinding(s) detected; k8s-credential-provider must use namespaced RoleBindings only (zero cluster-admin)", len(in.ClusterRoleBindings)),
			"replace ClusterRoleBinding with namespaced RoleBinding scoped strictly to dedicated tenant secret namespaces",
			backend.ErrPolicyViolation,
		)
	}

	rolesByKey := make(map[string]*rbacv1.Role, len(in.Roles))

	// 2. Audit every Role.
	for i, role := range in.Roles {
		if role == nil {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("RBAC audit failure: roles[%d] is nil", i),
				"remove nil Role entries",
				intent.ErrValidation,
			)
		}
		if strings.Contains(strings.ToLower(role.Name), "cluster-admin") {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-10/NT-13 RBAC violation: Role %q references forbidden cluster-admin", role.Name),
				"never use cluster-admin for credential-provider RBAC",
				backend.ErrPolicyViolation,
			)
		}
		if err := validateTenantSecretNamespace(role.Namespace, forbidden, gwNS); err != nil {
			return err
		}
		if len(role.Rules) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("RBAC audit failure: Role %s/%s has zero policy rules", role.Namespace, role.Name),
				"emit Roles only when mediated Secrets exist",
				intent.ErrValidation,
			)
		}

		for ri, rule := range role.Rules {
			if len(rule.NonResourceURLs) > 0 {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("NT-13 RBAC violation: Role %s/%s rule[%d] sets nonResourceURLs", role.Namespace, role.Name, ri),
					"remove nonResourceURLs from credential-provider Role",
					backend.ErrPolicyViolation,
				)
			}
			if len(rule.APIGroups) != 1 || rule.APIGroups[0] != "" {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("NT-13 RBAC violation: Role %s/%s rule[%d] apiGroups=%v (only core group [\"\"] permitted, zero wildcards)", role.Namespace, role.Name, ri, rule.APIGroups),
					"restrict apiGroups strictly to [\"\"]",
					backend.ErrPolicyViolation,
				)
			}
			if len(rule.Resources) != 1 || rule.Resources[0] != "secrets" {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("NT-13 RBAC violation: Role %s/%s rule[%d] resources=%v (only [\"secrets\"] permitted, zero wildcards)", role.Namespace, role.Name, ri, rule.Resources),
					"restrict resources strictly to [\"secrets\"]",
					backend.ErrPolicyViolation,
				)
			}
			if len(rule.Verbs) != 1 || rule.Verbs[0] != "get" {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("NT-13 RBAC violation: Role %s/%s rule[%d] verbs=%v (only [\"get\"] permitted; list/watch/write/wildcard forbidden)", role.Namespace, role.Name, ri, rule.Verbs),
					"restrict verbs strictly to [\"get\"]",
					backend.ErrPolicyViolation,
				)
			}
			if len(rule.ResourceNames) == 0 {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("C-05/NT-13 RBAC violation: Role %s/%s rule[%d] has empty resourceNames (grants access to all Secrets in namespace)", role.Namespace, role.Name, ri),
					"enumerate exact declared mediated Secret names in resourceNames",
					backend.ErrPolicyViolation,
				)
			}
			for _, rn := range rule.ResourceNames {
				if strings.Contains(rn, "*") {
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentCredentials,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("NT-13 RBAC violation: Role %s/%s rule[%d] contains wildcard resourceName %q", role.Namespace, role.Name, ri, rn),
						"enumerate exact Secret names without wildcards",
						backend.ErrPolicyViolation,
					)
				}
				if err := validateK8sSecretName("rbac.role.resourceNames", rn); err != nil {
					return err
				}
				if gatewaySecrets[rn] {
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentCredentials,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("C-05 RBAC violation: Role %s/%s grants k8s-credential-provider access to Model Gateway secret %q", role.Namespace, role.Name, rn),
						"expose: gateway secrets must reside only in the Model Gateway namespace and never in credential-provider RBAC",
						backend.ErrPolicyViolation,
					)
				}
			}
		}

		rolesByKey[role.Namespace+"/"+role.Name] = role

		if raw, err := json.Marshal(role); err == nil {
			if err := ValidateNoSecretLeaks(fmt.Sprintf("Role/%s/%s", role.Namespace, role.Name), string(raw), in.Canaries...); err != nil {
				return err
			}
		}
	}

	// 3. Audit every RoleBinding.
	for i, rb := range in.RoleBindings {
		if rb == nil {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("RBAC audit failure: roleBindings[%d] is nil", i),
				"remove nil RoleBinding entries",
				intent.ErrValidation,
			)
		}
		if err := validateTenantSecretNamespace(rb.Namespace, forbidden, gwNS); err != nil {
			return err
		}
		if rb.RoleRef.Kind != "Role" || rb.RoleRef.APIGroup != rbacv1.GroupName {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-05/NT-13 RBAC violation: RoleBinding %s/%s must reference a namespaced Role in rbac.authorization.k8s.io, got %s/%s", rb.Namespace, rb.Name, rb.RoleRef.APIGroup, rb.RoleRef.Kind),
				"bind strictly to a namespaced Role (never ClusterRole or cluster-admin)",
				backend.ErrPolicyViolation,
			)
		}
		if strings.Contains(strings.ToLower(rb.RoleRef.Name), "cluster-admin") || strings.Contains(rb.RoleRef.Name, "*") {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-10/NT-13 RBAC violation: RoleBinding %s/%s has forbidden roleRef.name %q", rb.Namespace, rb.Name, rb.RoleRef.Name),
				"reference the workload's least-privilege Role",
				backend.ErrPolicyViolation,
			)
		}
		if _, ok := rolesByKey[rb.Namespace+"/"+rb.RoleRef.Name]; !ok {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("RBAC audit failure: RoleBinding %s/%s references unknown Role %q in namespace %q", rb.Namespace, rb.Name, rb.RoleRef.Name, rb.Namespace),
				"ensure every RoleBinding references an audited least-privilege Role in the same namespace",
				backend.ErrPolicyViolation,
			)
		}
		if len(rb.Subjects) != 1 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-05/NT-13 RBAC violation: RoleBinding %s/%s must bind strictly to 1 subject (k8s-credential-provider ServiceAccount), got %d", rb.Namespace, rb.Name, len(rb.Subjects)),
				fmt.Sprintf("bind strictly to ServiceAccount %s/%s", subNS, saName),
				backend.ErrPolicyViolation,
			)
		}
		subj := rb.Subjects[0]
		if subj.Kind != rbacv1.ServiceAccountKind || subj.Name != saName || subj.Namespace != subNS {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-05/NT-13 RBAC violation: RoleBinding %s/%s binds unexpected subject %s %s/%s (expected ServiceAccount %s/%s)", rb.Namespace, rb.Name, subj.Kind, subj.Namespace, subj.Name, subNS, saName),
				fmt.Sprintf("bind strictly to ServiceAccount %s/%s", subNS, saName),
				backend.ErrPolicyViolation,
			)
		}

		if raw, err := json.Marshal(rb); err == nil {
			if err := ValidateNoSecretLeaks(fmt.Sprintf("RoleBinding/%s/%s", rb.Namespace, rb.Name), string(raw), in.Canaries...); err != nil {
				return err
			}
		}
	}

	return nil
}

// RBACGrantsSecretGet reports whether the given RBAC bundles authorize
// ServiceAccount substrateNS/saName to `get` Secret secretNS/secretName.
func RBACGrantsSecretGet(bundles []CredentialRBACBundle, substrateNS, saName, secretNS, secretName string) bool {
	if substrateNS == "" {
		substrateNS = DefaultSubstrateNamespace
	}
	if saName == "" {
		saName = CredentialProviderServiceAccountName
	}
	for _, bundle := range bundles {
		roles := make(map[string]*rbacv1.Role, len(bundle.Roles))
		for _, r := range bundle.Roles {
			if r != nil && r.Namespace == secretNS {
				roles[r.Name] = r
			}
		}
		for _, rb := range bundle.RoleBindings {
			if rb == nil || rb.Namespace != secretNS || rb.RoleRef.Kind != "Role" {
				continue
			}
			subjectMatch := false
			for _, s := range rb.Subjects {
				if s.Kind == rbacv1.ServiceAccountKind && s.Name == saName && s.Namespace == substrateNS {
					subjectMatch = true
					break
				}
			}
			if !subjectMatch {
				continue
			}
			role := roles[rb.RoleRef.Name]
			if role == nil {
				continue
			}
			for _, rule := range role.Rules {
				if slices.Contains(rule.APIGroups, "") &&
					slices.Contains(rule.Resources, "secrets") &&
					slices.Contains(rule.Verbs, "get") &&
					slices.Contains(rule.ResourceNames, secretName) {
					return true
				}
			}
		}
	}
	return false
}

func rbacNameForAtespace(atespace string) string {
	san := sanitizeDNSLabel(atespace)
	if san == "" {
		san = "workload"
	}
	base := "kc-cred-provider-" + san
	if len(base) <= 63 {
		return base
	}
	return joinDNSLabelSuffix(base, shortHash(atespace), 63)
}

func buildCredentialLabels(atespace string, extra map[string]string) map[string]string {
	labels := make(map[string]string, len(extra)+5)
	for k, v := range extra {
		labels[k] = v
	}
	labels[ownership.LabelManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppName] = ownership.AppNameValue
	labels[ownership.LabelComponent] = string(backend.ComponentCredentials)
	labels[ownership.LabelTarget] = string(intent.TargetKubernetes)
	labels[LabelCredentialProviderManaged] = "true"
	if san := sanitizeDNSLabel(atespace); san != "" {
		labels["kubeclaw.ai/atespace"] = truncateDNSLabel(san, 63)
	}
	return labels
}

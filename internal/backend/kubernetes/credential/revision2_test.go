package credential

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// Revision 2 negative tests for Board #78 (rev-w4-p07) findings 1-7.

func rev2EnvIntent() *intent.OpenClawIntent {
	in := buildTestK8sIntent("tenant-a", "rev2-env")
	in.Credentials = []intent.CredentialIntent{{
		Name:           "legacy",
		Provider:       "default",
		SecretName:     "legacy-secret",
		SecretKey:      "token",
		Expose:         intent.CredentialExposeEnv,
		Env:            "LEGACY_TOKEN",
		UnsafeAllowEnv: true,
	}}
	return in
}

func rev2MediatedCred(name, secret, header string, hosts ...string) intent.CredentialIntent {
	return intent.CredentialIntent{
		Name:       name,
		Provider:   "default",
		SecretName: secret,
		SecretKey:  "token",
		Expose:     intent.CredentialExposeMediated,
		Env:        strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_TOKEN",
		Hosts:      hosts,
		Inject:     &intent.CredentialInjectionIntent{Location: "header", Header: header, Prefix: "Token "},
	}
}

// Finding 1 (C-03): expose: env fails closed unless SnapshotFidelity is explicitly NONE.
func TestRev2F1SnapshotFidelityFailsClosedForExposeEnv(t *testing.T) {
	ctx := context.Background()
	fc := NewFakeClient().SeedSecret("tenant-a", "legacy-secret", "token", "kc-canary-rev2-f1")

	for _, fid := range []string{"", SnapshotFidelityUnspecified, SnapshotFidelityRootFS, SnapshotFidelityVolumes, SnapshotFidelityMemory} {
		t.Run("rejects_fidelity_"+fid, func(t *testing.T) {
			b, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc, SnapshotFidelity: fid})
			if err != nil {
				t.Fatalf("New(%q): %v", fid, err)
			}
			if _, err := b.BindCredentials(ctx, rev2EnvIntent(), backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("expose: env with SnapshotFidelity=%q must fail closed, got %v", fid, err)
			}
			if err := b.ValidateSources(ctx, rev2EnvIntent()); !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("ValidateSources with SnapshotFidelity=%q must fail closed, got %v", fid, err)
			}
		})
	}

	t.Run("default_config_rejects_env", func(t *testing.T) {
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
		if _, err := b.BindCredentials(ctx, rev2EnvIntent(), backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("Config{} must reject expose: env, got %v", err)
		}
	})

	t.Run("none_rejected_in_New_ADR016_1", func(t *testing.T) {
		for _, none := range []string{SnapshotFidelityNone, " snapshot_fidelity_none "} {
			if _, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc, SnapshotFidelity: none}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("New(%q) must fail with ErrCapabilityUnsupported, got %v", none, err)
			}
		}
	})

	t.Run("unknown_fidelity_rejected_in_New", func(t *testing.T) {
		for _, bad := range []string{"SNAPSHOT_FIDELITY_BOGUS", "memory", "none"} {
			if _, err := New(Config{SnapshotFidelity: bad}); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("New(SnapshotFidelity=%q) must fail, got %v", bad, err)
			}
		}
	})
}

// Finding 2 (C-05): exported validators/builders always merge default + configured forbidden namespaces.
func TestRev2F2ForbiddenNamespacesAlwaysMerged(t *testing.T) {
	policyFor := func(ns string) EgressPolicy {
		return EgressPolicy{Rules: []EgressRule{{HTTPS: &HTTPSRule{
			Hostnames: []string{"api.github.com"},
			Ports:     &Ports{Numbers: []int32{443}},
			Effects: &HttpRuleEffects{ReplaceHeaders: []ReplaceHeader{{
				Header: "Authorization", Prefix: "Bearer ", CredentialURI: CredentialURIPrefix + ns + "/s/token",
			}}},
		}}}}
	}
	partial := map[string]bool{"some-other-ns": true}

	for _, ns := range DefaultForbiddenNamespaces {
		t.Run("ValidateEgressPolicy_nil_map_"+ns, func(t *testing.T) {
			if err := ValidateEgressPolicy(policyFor(ns), nil); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected %q rejected with nil map, got %v", ns, err)
			}
		})
		t.Run("ValidateEgressPolicy_partial_map_"+ns, func(t *testing.T) {
			if err := ValidateEgressPolicy(policyFor(ns), partial); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected %q rejected with partial map, got %v", ns, err)
			}
		})
		doc := NamespacePolicyDocument{Policies: []NamespacePolicyEntry{{Atespace: "kc-tenant-a-app", AllowedNamespaces: []string{ns}}}}
		t.Run("ValidateNamespacePolicy_nil_map_"+ns, func(t *testing.T) {
			if err := ValidateNamespacePolicy(doc, nil); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected %q rejected, got %v", ns, err)
			}
		})
		t.Run("BuildNamespacePolicyConfigMap_partial_map_"+ns, func(t *testing.T) {
			if _, err := BuildNamespacePolicyConfigMap("", doc, partial); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected %q rejected, got %v", ns, err)
			}
		})
		t.Run("BuildCredentialProviderRBAC_partial_map_"+ns, func(t *testing.T) {
			_, err := BuildCredentialProviderRBAC(RBACOptions{
				Atespace: "kc-tenant-a-app", SecretNamespace: ns, SecretNames: []string{"s"},
				ForbiddenNamespaces: partial,
			})
			if !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected %q rejected with partial custom map, got %v", ns, err)
			}
		})
	}

	t.Run("custom_gateway_namespace", func(t *testing.T) {
		const gw = "custom-gw"
		if err := ValidateEgressPolicy(policyFor(gw), nil, gw); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("ValidateEgressPolicy: custom gateway ns not rejected: %v", err)
		}
		doc := NamespacePolicyDocument{Policies: []NamespacePolicyEntry{{Atespace: "kc-x", AllowedNamespaces: []string{gw}}}}
		if err := ValidateNamespacePolicy(doc, nil, gw); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("ValidateNamespacePolicy: custom gateway ns not rejected: %v", err)
		}
		if _, err := BuildNamespacePolicyConfigMap("", doc, partial, gw); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("BuildNamespacePolicyConfigMap: custom gateway ns not rejected: %v", err)
		}
		if _, err := BuildCredentialProviderRBAC(RBACOptions{
			Atespace: "kc-x", SecretNamespace: gw, SecretNames: []string{"s"},
			ForbiddenNamespaces: partial, GatewayNamespace: gw,
		}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("BuildCredentialProviderRBAC: custom gateway ns not rejected: %v", err)
		}
	})

	t.Run("custom_substrate_namespace_in_configmap_builder", func(t *testing.T) {
		doc := NamespacePolicyDocument{Policies: []NamespacePolicyEntry{{Atespace: "kc-x", AllowedNamespaces: []string{"custom-ate"}}}}
		if _, err := BuildNamespacePolicyConfigMap("custom-ate", doc, nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("custom substrate ns grant not rejected: %v", err)
		}
	})

	t.Run("custom_controller_namespace_in_rbac_builder", func(t *testing.T) {
		if _, err := BuildCredentialProviderRBAC(RBACOptions{
			Atespace: "kc-x", SecretNamespace: "custom-ctrl", SecretNames: []string{"s"},
			ForbiddenNamespaces: partial, ControllerNamespace: "custom-ctrl",
		}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("custom controller ns not rejected: %v", err)
		}
	})

	t.Run("AuditRBAC_custom_gateway_namespace", func(t *testing.T) {
		bundle, err := BuildCredentialProviderRBAC(RBACOptions{Atespace: "kc-x", SecretNamespace: "custom-gw", SecretNames: []string{"s"}})
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if err := AuditRBAC(RBACAuditInput{Roles: bundle.Roles, RoleBindings: bundle.RoleBindings, GatewayNamespace: "custom-gw"}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("AuditRBAC must reject custom gateway ns, got %v", err)
		}
	})

	t.Run("backend_custom_gateway_rejected_for_mediated", func(t *testing.T) {
		fc := NewFakeClient().SeedSecret("custom-gw", "github-token", "token", "kc-canary-rev2-f2")
		b, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc, GatewayNamespace: "custom-gw", SecretNamespaceForWorkload: func(backend.WorkloadRef) string { return "custom-gw" }})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		in := buildTestK8sIntent("tenant-a", "f2")
		in.Credentials = in.Credentials[1:2]
		if _, err := b.BindCredentials(context.Background(), in, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected custom gateway ns rejection, got %v", err)
		}
	})
}

// Finding 3 (NT-13): AuditRBAC bypasses and RBAC name collisions.
func TestRev2F3AuditRBACBypasses(t *testing.T) {
	base, err := BuildCredentialProviderRBAC(RBACOptions{Atespace: "kc-tenant-a-app", SecretNamespace: "tenant-a", SecretNames: []string{"github-token"}})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if err := AuditRBAC(RBACAuditInput{Roles: base.Roles, RoleBindings: base.RoleBindings}); err != nil {
		t.Fatalf("baseline audit failed: %v", err)
	}

	mutate := func(fn func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput) RBACAuditInput {
		return fn(base.Roles[0].DeepCopy(), base.RoleBindings[0].DeepCopy())
	}
	cases := map[string]func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput{
		"role_kind_ClusterRole": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			r.Kind = "ClusterRole"
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"rolebinding_kind_ClusterRoleBinding": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			rb.Kind = "ClusterRoleBinding"
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"role_apiVersion_not_rbac": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			r.APIVersion = "v1"
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"role_empty_name": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			r.Name = ""
			rb.RoleRef.Name = ""
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"role_non_rfc1123_name": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			r.Name = "Bad_Name"
			rb.RoleRef.Name = "Bad_Name"
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"rolebinding_empty_name": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			rb.Name = ""
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"rolebinding_name_cluster_admin": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			rb.Name = "cluster-admin"
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"duplicate_role_ns_name": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			return RBACAuditInput{Roles: []*rbacv1.Role{r, r.DeepCopy()}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"duplicate_rolebinding_ns_name": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb, rb.DeepCopy()}}
		},
		"serviceaccount_subject_with_apigroup": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			rb.Subjects[0].APIGroup = rbacv1.GroupName
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"role_aggregate_to_admin_label": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			r.Labels["rbac.authorization.k8s.io/aggregate-to-admin"] = "true"
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
		"rolebinding_aggregate_to_edit_label": func(r *rbacv1.Role, rb *rbacv1.RoleBinding) RBACAuditInput {
			rb.Labels["rbac.authorization.k8s.io/aggregate-to-edit"] = "true"
			return RBACAuditInput{Roles: []*rbacv1.Role{r}, RoleBindings: []*rbacv1.RoleBinding{rb}}
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			if err := AuditRBAC(mutate(fn)); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected ErrPolicyViolation, got %v", err)
			}
		})
	}

	t.Run("rbac_name_no_collision_for_sanitized_inputs", func(t *testing.T) {
		a, b := rbacNameForAtespace("a_b"), rbacNameForAtespace("a-b")
		if a == b {
			t.Fatalf("rbacNameForAtespace collision: %q", a)
		}
		if b != "kc-cred-provider-a-b" {
			t.Fatalf("canonical atespace should keep readable name, got %q", b)
		}
		if rbacNameForAtespace("A-B") == b {
			t.Fatal("case-differing atespace must not collide with canonical name")
		}
	})
}

// Finding 4: the shared namespace-policy ConfigMap never carries per-workload owner labels.
func TestRev2F4SharedNamespacePolicyConfigMapHasNoOwnerLabels(t *testing.T) {
	ctx := context.Background()
	fc := NewFakeClient().SeedSecret("tenant-a", "github-token", "token", "kc-canary-rev2-f4")
	b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
	in := buildTestK8sIntent("tenant-a", "f4")
	in.Credentials = in.Credentials[1:2]
	owner := map[string]string{
		ownership.LabelOwnerUID:       "uid-1234",
		ownership.LabelOwnerName:      "f4",
		ownership.LabelOwnerNamespace: "tenant-a",
		ownership.LabelAppInstance:    "f4",
	}
	if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{OwnershipLabels: owner}); err != nil {
		t.Fatalf("bind: %v", err)
	}
	cm := fc.NamespacePolicyConfigMap()
	if cm == nil {
		t.Fatal("expected namespace-policy ConfigMap")
	}
	for k := range owner {
		if _, ok := cm.Labels[k]; ok {
			t.Fatalf("shared ConfigMap carries per-workload label %q: %v", k, cm.Labels)
		}
	}
	if cm.Labels[LabelCredentialProviderManaged] != "true" || cm.Labels[ownership.LabelManagedBy] == "" {
		t.Fatalf("shared ConfigMap missing cluster-level management labels: %v", cm.Labels)
	}
	// Per-workload RBAC keeps its ownership labels.
	rb := fc.RBACSnapshot()[CanonicalWorkloadKey(backend.WorkloadRefFromIntent(in))]
	if len(rb.Roles) != 1 || rb.Roles[0].Labels[ownership.LabelOwnerUID] != "uid-1234" {
		t.Fatalf("workload RBAC should keep owner labels, got %+v", rb.Roles)
	}
}

// Finding 5 (NT-08): protocol conflicts and wildcard/exact shadowing fail closed.
func TestRev2F5ProtocolConflictAndWildcardShadowing(t *testing.T) {
	ctx := context.Background()
	newBackend := func() (*Backend, *FakeClient) {
		fc := NewFakeClient().
			SeedSecret("tenant-a", "slack-a", "token", "kc-canary-rev2-slack-a").
			SeedSecret("tenant-a", "slack-b", "token", "kc-canary-rev2-slack-b")
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
		return b, fc
	}
	mk := func(allow []intent.NetworkAllowRuleIntent, creds ...intent.CredentialIntent) *intent.OpenClawIntent {
		in := buildTestK8sIntent("tenant-a", "f5")
		in.Network.Allow = allow
		in.Credentials = creds
		return in
	}
	httpsR := func(h string) intent.NetworkAllowRuleIntent {
		return intent.NetworkAllowRuleIntent{Host: h, Port: 443, Protocol: "https"}
	}
	tlsR := func(h string) intent.NetworkAllowRuleIntent {
		return intent.NetworkAllowRuleIntent{Host: h, Port: 443, Protocol: "tls"}
	}
	credA := rev2MediatedCred("slack-a", "slack-a", "X-Slack-Token", "hooks.slack.com")

	rejects := map[string]*intent.OpenClawIntent{
		"wildcard_https_plus_exact_tls_cred_on_exact": mk([]intent.NetworkAllowRuleIntent{httpsR("*.slack.com"), tlsR("hooks.slack.com")}, credA),
		"exact_https_plus_exact_tls_same_hostport":    mk([]intent.NetworkAllowRuleIntent{httpsR("hooks.slack.com"), tlsR("hooks.slack.com")}, credA),
		"exact_https_plus_exact_tls_no_credentials":   mk([]intent.NetworkAllowRuleIntent{httpsR("hooks.slack.com"), tlsR("hooks.slack.com")}),
		"mediated_wildcard_shadowed_by_exact_tls": mk([]intent.NetworkAllowRuleIntent{httpsR("*.slack.com"), tlsR("hooks.slack.com")},
			rev2MediatedCred("slack-a", "slack-a", "X-Slack-Token", "*.slack.com")),
	}
	for name, in := range rejects {
		t.Run(name, func(t *testing.T) {
			b, fc := newBackend()
			if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected ErrPolicyViolation, got %v", err)
			}
			if fc.EgressPolicyCount() != 0 || len(fc.RBACSnapshot()) != 0 {
				t.Fatal("rejected bind must not mutate cluster state")
			}
		})
	}

	t.Run("overlapping_wildcard_and_exact_creds_same_header_conflict", func(t *testing.T) {
		b, _ := newBackend()
		in := mk([]intent.NetworkAllowRuleIntent{httpsR("*.slack.com")},
			rev2MediatedCred("slack-a", "slack-a", "Authorization", "*.slack.com"),
			rev2MediatedCred("slack-b", "slack-b", "Authorization", "hooks.slack.com"))
		if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); !errors.Is(err, backend.ErrConflict) {
			t.Fatalf("expected ErrConflict for overlapping wildcard+exact header, got %v", err)
		}
	})

	t.Run("exact_https_under_mediated_wildcard_keeps_mediation", func(t *testing.T) {
		b, fc := newBackend()
		in := mk([]intent.NetworkAllowRuleIntent{httpsR("*.slack.com"), httpsR("hooks.slack.com")},
			rev2MediatedCred("slack-a", "slack-a", "X-Slack-Token", "*.slack.com"))
		if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); err != nil {
			t.Fatalf("bind: %v", err)
		}
		ref := backend.WorkloadRefFromIntent(in)
		ph := PlaceholderForCredential(ref, "slack-a")
		res := fc.EvaluateOutboundRequest(OutboundRequest{
			Atespace: AtespaceNameForRef(ref), Actor: ActorNameForRef(ref), Protocol: "https",
			Host: "hooks.slack.com", Port: 443, Headers: map[string]string{"X-Slack-Token": ph},
		})
		if !res.Forwarded || res.UpstreamHeaders["X-Slack-Token"] != "Token kc-canary-rev2-slack-a" {
			t.Fatalf("exact rule shadowed wildcard mediation: %+v", res)
		}
	})

	t.Run("ValidateEgressPolicy_rejects_exact_rule_without_wildcard_effects", func(t *testing.T) {
		uri, _ := CredentialURI("tenant-a", "slack-a", "token")
		p := EgressPolicy{Rules: []EgressRule{
			{HTTPS: &HTTPSRule{Hostnames: []string{"*.slack.com"}, Ports: &Ports{Numbers: []int32{443}},
				Effects: &HttpRuleEffects{ReplaceHeaders: []ReplaceHeader{{Header: "X-Slack-Token", CredentialURI: uri}}}}},
			{HTTPS: &HTTPSRule{Hostnames: []string{"hooks.slack.com"}, Ports: &Ports{Numbers: []int32{443}}}},
		}}
		if err := ValidateEgressPolicy(p, nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected shadowing rejection, got %v", err)
		}
	})

	t.Run("ValidateEgressPolicy_allows_distinct_ports", func(t *testing.T) {
		p := EgressPolicy{Rules: []EgressRule{
			{HTTPS: &HTTPSRule{Hostnames: []string{"hooks.slack.com"}, Ports: &Ports{Numbers: []int32{443}}}},
			{TLSPassthrough: &TLSPassthroughRule{Hostnames: []string{"hooks.slack.com"}, Ports: &Ports{Numbers: []int32{8443}}}},
		}}
		if err := ValidateEgressPolicy(p, nil); err != nil {
			t.Fatalf("distinct ports should not conflict: %v", err)
		}
	})
}

// Finding 6: rollback correctness, per-workload locking, and Force unbind error reporting.
func TestRev2F6RollbackConcurrencyAndForceUnbind(t *testing.T) {
	ctx := context.Background()
	seed := func() *FakeClient {
		return NewFakeClient().
			SeedSecret("tenant-a", "github-token", "token", "kc-canary-rev2-gh").
			SeedSecret("tenant-a", "slack-webhook", "bot-token", "kc-canary-rev2-slack").
			SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "kc-canary-rev2-gw")
	}
	githubOnly := func() *intent.OpenClawIntent {
		in := buildTestK8sIntent("tenant-a", "f6")
		in.Credentials = in.Credentials[1:2]
		return in
	}
	widened := func() *intent.OpenClawIntent {
		in := buildTestK8sIntent("tenant-a", "f6")
		in.Credentials = in.Credentials[1:3]
		return in
	}
	ref := backend.WorkloadRefFromIntent(githubOnly())
	resourceNames := func(fc *FakeClient) []string {
		bundle, ok := fc.RBACSnapshot()[CanonicalWorkloadKey(ref)]
		if !ok || len(bundle.Roles) == 0 {
			return nil
		}
		return bundle.Roles[0].Rules[0].ResourceNames
	}
	grant := func(fc *FakeClient) []string {
		doc, _ := fc.GetNamespacePolicy(ctx)
		for _, e := range doc.Policies {
			if e.Atespace == AtespaceNameForRef(ref) {
				return e.AllowedNamespaces
			}
		}
		return nil
	}

	t.Run("rebind_failure_restores_previous_narrower_rbac", func(t *testing.T) {
		fc := seed()
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
		if _, err := b.BindCredentials(ctx, githubOnly(), backend.ApplyOptions{}); err != nil {
			t.Fatalf("initial bind: %v", err)
		}
		fc.SetFaults(FakeClientFaults{UpsertEgressPolicyErr: errors.New("ateapi unavailable")})
		if _, err := b.BindCredentials(ctx, widened(), backend.ApplyOptions{}); err == nil {
			t.Fatal("expected widened re-bind to fail")
		}
		if got := resourceNames(fc); !slices.Equal(got, []string{"github-token"}) {
			t.Fatalf("widened RBAC not rolled back, resourceNames=%v", got)
		}
		if got := grant(fc); !slices.Equal(got, []string{"tenant-a"}) {
			t.Fatalf("previous grant not preserved: %v", got)
		}
	})

	t.Run("post_restart_transient_failure_keeps_live_grants", func(t *testing.T) {
		fc := seed()
		b1, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
		if _, err := b1.BindCredentials(ctx, githubOnly(), backend.ApplyOptions{}); err != nil {
			t.Fatalf("initial bind: %v", err)
		}
		b2, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc}) // simulated controller restart: empty in-memory bindings
		fc.SetFaults(FakeClientFaults{UpsertEgressPolicyErr: errors.New("transient")})
		if _, err := b2.BindCredentials(ctx, githubOnly(), backend.ApplyOptions{}); err == nil {
			t.Fatal("expected bind to fail")
		}
		fc.SetFaults(FakeClientFaults{})
		if got := resourceNames(fc); !slices.Equal(got, []string{"github-token"}) {
			t.Fatalf("live RBAC deleted after restart + transient failure: %v", got)
		}
		if got := grant(fc); !slices.Equal(got, []string{"tenant-a"}) {
			t.Fatalf("live grant deleted after restart + transient failure: %v", got)
		}
		if fc.EgressPolicyCount() != 1 {
			t.Fatalf("live EgressPolicy should remain, count=%d", fc.EgressPolicyCount())
		}
	})

	t.Run("snapshot_read_failure_mutates_nothing", func(t *testing.T) {
		fc := seed()
		fc.SetFaults(FakeClientFaults{GetRBACErr: errors.New("apiserver down")})
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
		if _, err := b.BindCredentials(ctx, githubOnly(), backend.ApplyOptions{}); err == nil {
			t.Fatal("expected bind to fail when prior RBAC cannot be read")
		}
		fc.SetFaults(FakeClientFaults{})
		if len(fc.RBACSnapshot()) != 0 || grant(fc) != nil || fc.EgressPolicyCount() != 0 {
			t.Fatal("bind mutated state despite failed snapshot read")
		}
	})

	// Concurrency is covered deterministically by TestRev3GatedBindBlocksUnbindIncludingAliases.

	for name, faults := range map[string]FakeClientFaults{
		"delete_rbac_generic_error":         {DeleteRBACErr: errors.New("rbac delete failed")},
		"delete_egress_backend_unavailable": {DeleteEgressPolicyErr: backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeBackendUnavailable, "down", "", backend.ErrBackendUnavailable)},
	} {
		t.Run("force_unbind_continues_but_returns_error_"+name, func(t *testing.T) {
			fc := seed()
			b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
			if _, err := b.BindCredentials(ctx, githubOnly(), backend.ApplyOptions{}); err != nil {
				t.Fatalf("bind: %v", err)
			}
			fc.SetFaults(faults)
			if err := b.UnbindCredentials(ctx, ref, backend.DeleteOptions{Force: true}); err == nil {
				t.Fatal("Force unbind must still return revocation errors")
			}
			// Cleanup continued past the failing step.
			if grant(fc) != nil {
				t.Fatal("Force unbind did not continue to prune the namespace-policy grant")
			}
			if faults.DeleteEgressPolicyErr != nil && len(fc.RBACSnapshot()) != 0 {
				t.Fatal("Force unbind did not continue to delete RBAC")
			}
			if faults.DeleteRBACErr != nil && fc.EgressPolicyCount() != 0 {
				t.Fatal("Force unbind did not delete EgressPolicy")
			}
			if _, ok := b.Binding(ref); !ok {
				t.Fatal("binding record must be kept while revocation is incomplete")
			}
			fc.SetFaults(FakeClientFaults{})
			if err := b.UnbindCredentials(ctx, ref, backend.DeleteOptions{Force: true}); err != nil {
				t.Fatalf("retry unbind: %v", err)
			}
		})
	}
}

// Finding 7 (C-04): OPENCLAW_GATEWAY_TOKEN checks are consistent and case-insensitive.
func TestRev2F7GatewayTokenChecksCaseInsensitive(t *testing.T) {
	ctx := context.Background()
	fc := NewFakeClient().SeedSecret("tenant-a", "legacy-secret", "token", "kc-canary-rev2-f7")

	t.Run("env_expose_substring_name_rejected", func(t *testing.T) {
		// ADR-016.1: expose: env is refused before env-name checks run.
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc, SnapshotFidelity: SnapshotFidelityVolumes})
		in := rev2EnvIntent()
		in.Credentials[0].Env = "OPENCLAW_GATEWAY_TOKEN_V2"
		if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("expected ErrCapabilityUnsupported, got %v", err)
		}
	})
	t.Run("mediated_prefixed_name_rejected", func(t *testing.T) {
		b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: NewFakeClient().SeedSecret("tenant-a", "github-token", "token", "kc-canary-rev2-f7b")})
		in := buildTestK8sIntent("tenant-a", "f7")
		in.Credentials = in.Credentials[1:2]
		in.Credentials[0].Env = "X_OPENCLAW_GATEWAY_TOKEN"
		if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation, got %v", err)
		}
	})
	t.Run("snapshot_artifact_lowercase_rejected", func(t *testing.T) {
		err := ValidateSnapshotArtifacts(map[string][]byte{"env": []byte("openclaw_gateway_token=abc")})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation, got %v", err)
		}
	})
	t.Run("actor_env_lowercase_rejected", func(t *testing.T) {
		err := ValidateActorEnv([]ActorEnvVar{{Name: "openclaw_gateway_token", Value: "x"}})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation, got %v", err)
		}
	})
}

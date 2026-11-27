package telemetry

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	sigsyaml "sigs.k8s.io/yaml"
)

// LoadCollectorManifestDir reads every *.yaml/*.yml file in dir (kustomization.yaml
// excepted), strictly decodes each document, and assembles a CollectorManifestBundle.
// It fails closed on unknown kinds (DaemonSet, RBAC, Ingress, ...), unknown fields,
// and duplicate kinds, so the bundle audit covers everything that would be applied.
func LoadCollectorManifestDir(dir string) (*CollectorManifestBundle, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read collector manifest dir: %w", err)
	}
	bundle := &CollectorManifestBundle{}
	seen := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		ext := filepath.Ext(name)
		if e.IsDir() || (ext != ".yaml" && ext != ".yml") || name == "kustomization.yaml" || name == "kustomization.yml" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		for i, doc := range splitYAMLDocuments(raw) {
			var meta struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
			}
			if err := sigsyaml.Unmarshal(doc, &meta); err != nil {
				return nil, policyErr(fmt.Sprintf("%s document %d is not valid YAML", name, i), "fix the manifest")
			}
			if prev, dup := seen[meta.Kind]; dup {
				return nil, policyErr(fmt.Sprintf("duplicate %s in %s (already in %s)", meta.Kind, name, prev), "declare each collector resource once")
			}
			seen[meta.Kind] = name
			var target any
			switch meta.APIVersion + "/" + meta.Kind {
			case "v1/Namespace":
				bundle.Namespace = &corev1.Namespace{}
				target = bundle.Namespace
			case "v1/ServiceAccount":
				bundle.ServiceAccount = &corev1.ServiceAccount{}
				target = bundle.ServiceAccount
			case "v1/ConfigMap":
				bundle.ConfigMap = &corev1.ConfigMap{}
				target = bundle.ConfigMap
			case "apps/v1/Deployment":
				bundle.Deployment = &appsv1.Deployment{}
				target = bundle.Deployment
			case "v1/Service":
				bundle.Service = &corev1.Service{}
				target = bundle.Service
			case "networking.k8s.io/v1/NetworkPolicy":
				bundle.NetworkPolicy = &networkingv1.NetworkPolicy{}
				target = bundle.NetworkPolicy
			default:
				return nil, policyErr(
					fmt.Sprintf("%s declares forbidden kind %s/%s (only Namespace, ServiceAccount, ConfigMap, Deployment, Service, NetworkPolicy)", name, meta.APIVersion, meta.Kind),
					"remove DaemonSets, RBAC, Ingress, and other resources from the collector bundle",
				)
			}
			if err := sigsyaml.UnmarshalStrict(doc, target); err != nil {
				return nil, policyErr(fmt.Sprintf("%s %s has unknown or invalid fields", name, meta.Kind), "fix the manifest fields")
			}
		}
	}
	return bundle, nil
}

func splitYAMLDocuments(raw []byte) [][]byte {
	var docs [][]byte
	for _, part := range bytes.Split(raw, []byte("\n---")) {
		lines := strings.Split(string(part), "\n")
		hasContent := slices.ContainsFunc(lines, func(l string) bool {
			t := strings.TrimSpace(l)
			return t != "" && t != "---" && !strings.HasPrefix(t, "#")
		})
		if hasContent {
			docs = append(docs, part)
		}
	}
	return docs
}

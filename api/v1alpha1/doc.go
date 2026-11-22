// Package v1alpha1 contains the public KubeClaw intent API (kubeclaw.ai/v1alpha1).
//
// All types in this package express backend-neutral OpenClaw workload intent.
// Backend implementation primitives (Docker/sbx, Agent Substrate, gVisor,
// Kubernetes RuntimeClass, CNI policy objects, model gateway CRDs) MUST NOT
// appear in this package.
//
// +kubebuilder:object:generate=true
// +groupName=kubeclaw.ai
package v1alpha1

//go:generate go run ./cmd/crdgen

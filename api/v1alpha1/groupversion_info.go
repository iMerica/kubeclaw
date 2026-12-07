package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	// GroupName is the Kubernetes API group for KubeClaw public intent resources.
	GroupName = "kubeclaw.ai"
	// Version is the API version for this package.
	Version = "v1alpha1"
	// OpenClawKind is the Kind name for the OpenClaw resource.
	OpenClawKind = "OpenClaw"
	WorkloadKind = "KubeClawWorkload"
	// OpenClawPlural is the plural resource name for OpenClaw.
	OpenClawPlural = "openclaws"
)

var (
	// GroupVersion is group version used to register these objects.
	GroupVersion = schema.GroupVersion{Group: GroupName, Version: Version}

	// SchemeGroupVersion is an alias for GroupVersion for k8s.io/apimachinery conventions.
	SchemeGroupVersion = GroupVersion

	// SchemeBuilder is used to add Go types to the GroupVersionKind scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types in this group-version to the given scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

// Kind takes an unqualified kind and returns back a Group qualified GroupKind.
func Kind(kind string) schema.GroupKind {
	return SchemeGroupVersion.WithKind(kind).GroupKind()
}

// Resource takes an unqualified resource and returns a Group qualified GroupResource.
func Resource(resource string) schema.GroupResource {
	return SchemeGroupVersion.WithResource(resource).GroupResource()
}

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(SchemeGroupVersion,
		&OpenClaw{},
		&OpenClawList{},
	)
	scheme.AddKnownTypeWithName(GroupVersion.WithKind(WorkloadKind), &OpenClaw{})
	scheme.AddKnownTypeWithName(GroupVersion.WithKind(WorkloadKind+"List"), &OpenClawList{})
	metav1.AddToGroupVersion(scheme, SchemeGroupVersion)
	return nil
}

package preflight

import (
	"fmt"

	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	"github.com/iMerica/kubeclaw/internal/intent"
	oceprod "github.com/iMerica/kubeclaw/internal/oce/production"
)

// OCEInstallCheck validates that the target OCE + KubeClaw combination matches
// the pinned compatibility manifest and supported driver composition before mutation.
func CheckOCECompatibility(
	manifest dependencies.Manifest,
	target intent.RuntimeTarget,
	observedCommit string,
	observedContract string,
	sandboxDriver string,
) error {
	if err := manifest.Validate(); err != nil {
		return err
	}
	if err := manifest.Spec.OpenClawEnterprise.CheckVersionSkew(observedCommit, observedContract); err != nil {
		return err
	}
	switch target {
	case intent.TargetLocal:
		if sandboxDriver != "" {
			return fmt.Errorf("local target uses Docker Sandbox (sbx); external sandboxDriver %q is unsupported", sandboxDriver)
		}
		return nil
	case intent.TargetKubernetes:
		return oceprod.ValidateDriverComposition(sandboxDriver)
	default:
		return fmt.Errorf("unsupported runtime target %q (only local and kubernetes are supported; no vanilla OpenClaw mode)", target)
	}
}

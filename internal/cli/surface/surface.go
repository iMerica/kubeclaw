// Package surface defines the KubeClaw top-level commands whose behavior lands
// in later phases (dev, deploy, model, credential). Until then each command
// fails closed: it changes nothing and exits non-zero.
package surface

import (
	"errors"

	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	"github.com/spf13/cobra"
)

// ErrNotAvailable marks a command that is not implemented in this build.
var ErrNotAvailable = errors.New("not available")

type notAvailable struct{ name string }

func (e notAvailable) Error() string { return clicopy.ErrNotAvailable(e.name) }
func (e notAvailable) Unwrap() error { return ErrNotAvailable }
func (e notAvailable) ExitCode() int { return 1 }

func stub(use, short, long, group string, dryRun bool) *cobra.Command {
	c := &cobra.Command{
		Use:          use,
		Short:        short,
		Long:         long,
		GroupID:      group,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return notAvailable{name: cmd.Name()}
		},
	}
	c.Flags().StringP("file", "f", clicopy.DefaultFile, clicopy.FlagFile)
	if dryRun {
		c.Flags().Bool("dry-run", false, clicopy.FlagDryRun)
	}
	return c
}

// Dev returns the kubeclaw dev command.
func Dev() *cobra.Command {
	return stub(clicopy.DevUse, clicopy.DevShort, clicopy.DevLong, clicopy.GroupCore, false)
}

// Deploy returns the kubeclaw deploy command.
func Deploy() *cobra.Command {
	return stub(clicopy.DeployUse, clicopy.DeployShort, clicopy.DeployLong, clicopy.GroupCore, true)
}

// Model returns the kubeclaw model command.
func Model() *cobra.Command {
	return stub(clicopy.ModelUse, clicopy.ModelShort, clicopy.ModelLong, clicopy.GroupPolicy, false)
}

// Credential returns the kubeclaw credential command.
func Credential() *cobra.Command {
	return stub(clicopy.CredentialUse, clicopy.CredentialShort, clicopy.CredentialLong, clicopy.GroupPolicy, false)
}

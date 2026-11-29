package main

import (
	"errors"
	"fmt"
	"os"

	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	"github.com/iMerica/kubeclaw/internal/cli/surface"
	"github.com/iMerica/kubeclaw/internal/config"
	"github.com/iMerica/kubeclaw/internal/tui"
	"github.com/spf13/cobra"
)

var (
	namespace  string
	release    string
	kubeconfig string
	verbose    bool
)

var rootCmd = &cobra.Command{
	Use:   "kubeclaw",
	Short: clicopy.RootShort,
	Long:  tui.RenderLogo() + "\n" + clicopy.RootLong,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		if verbose {
			fmt.Fprintf(os.Stderr, "%s kubeclaw %s (%s)\n",
				tui.Muted.Render("debug:"),
				config.Version, config.Commit)
		}
	},
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&namespace, "namespace", "n", config.DefaultNamespace, "Kubernetes namespace")
	rootCmd.PersistentFlags().StringVarP(&release, "release", "r", config.DefaultRelease, "Helm release name")
	rootCmd.PersistentFlags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig (default: $KUBECONFIG or ~/.kube/config)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Enable verbose output")

	rootCmd.AddGroup(
		&cobra.Group{ID: clicopy.GroupCore, Title: clicopy.GroupCoreName},
		&cobra.Group{ID: clicopy.GroupPolicy, Title: clicopy.GroupPolicyName},
		&cobra.Group{ID: clicopy.GroupOps, Title: clicopy.GroupOpsName},
	)

	// KubeClaw command surface (W6-P01).
	rootCmd.AddCommand(surface.Dev(), surface.Deploy())
	for _, c := range []*cobra.Command{policyCmd, allowCmd, denyCmd} {
		c.GroupID = clicopy.GroupPolicy
	}
	rootCmd.AddCommand(policyCmd, allowCmd, denyCmd, surface.Model(), surface.Credential())
	statusCmd.Short, statusCmd.GroupID = clicopy.StatusShort, clicopy.GroupOps
	doctorCmd.Short, doctorCmd.GroupID = clicopy.DoctorShort, clicopy.GroupOps
	versionCmd.Short = clicopy.VersionShort
	rootCmd.AddCommand(statusCmd, doctorCmd, versionCmd)

	// Obsolete Helm-first commands: hidden, deleted by W6-P07.
	for _, c := range obsoleteCommands() {
		c.Hidden = true
		c.Deprecated = clicopy.Deprecated(c.Name())
		rootCmd.AddCommand(c)
	}
	for _, f := range []string{"namespace", "release", "kubeconfig"} {
		_ = rootCmd.PersistentFlags().MarkHidden(f)
	}

	// Register colon-syntax aliases as top-level commands
	rootCmd.AddCommand(&cobra.Command{
		Use:    "skillstack:add",
		Short:  "Enable a SkillStack domain (alias for skillstack add)",
		Args:   cobra.ExactArgs(1),
		Hidden: true,
		RunE:   skillstackAddRunE,
	})
	rootCmd.AddCommand(&cobra.Command{
		Use:    "skillstack:remove",
		Short:  "Disable a SkillStack domain (alias for skillstack remove)",
		Args:   cobra.ExactArgs(1),
		Hidden: true,
		RunE:   skillstackRemoveRunE,
	})
	rootCmd.AddCommand(&cobra.Command{
		Use:    "skillstack:list",
		Short:  "List SkillStack domains (alias for skillstack list)",
		Hidden: true,
		RunE:   skillstackListRunE,
	})
}

// obsoleteCommands lists the Helm-first commands marked for deletion (W6-P07).
func obsoleteCommands() []*cobra.Command {
	return []*cobra.Command{installCmd, updateCmd, destroyCmd, logsCmd, shellCmd, skillstackCmd}
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		var ec interface{ ExitCode() int }
		if errors.As(err, &ec) {
			os.Exit(ec.ExitCode())
		}
		os.Exit(1)
	}
}

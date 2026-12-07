package main

import (
	"errors"
	"fmt"
	"os"

	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	"github.com/iMerica/kubeclaw/internal/config"
	"github.com/iMerica/kubeclaw/internal/tui"
	"github.com/spf13/cobra"
)

var (
	namespace  string
	kubeconfig string
	verbose    bool
)

var rootCmd = &cobra.Command{
	Use:   "kubeclaw",
	Short: clicopy.RootShort,
	Long:  tui.RenderLogo() + "\n" + clicopy.RootLong,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		if file := cmd.Flags().Lookup("file"); file != nil && !file.Changed && file.DefValue == clicopy.DefaultFile {
			if _, err := os.Lstat(clicopy.DefaultFile); os.IsNotExist(err) {
				if _, err := os.Lstat("openclaw.yaml"); err == nil {
					_ = file.Value.Set("openclaw.yaml")
				}
			}
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "%s kubeclaw %s (%s)\n",
				tui.Muted.Render("debug:"),
				config.Version, config.Commit)
		}
	},
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&namespace, "namespace", "n", config.DefaultNamespace, "Kubernetes namespace")
	rootCmd.PersistentFlags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig (default: $KUBECONFIG or ~/.kube/config)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Enable verbose output")

	rootCmd.AddGroup(
		&cobra.Group{ID: clicopy.GroupCore, Title: clicopy.GroupCoreName},
		&cobra.Group{ID: clicopy.GroupPolicy, Title: clicopy.GroupPolicyName},
		&cobra.Group{ID: clicopy.GroupOps, Title: clicopy.GroupOpsName},
	)

	// KubeClaw command surface (W6-P01).
	rootCmd.AddCommand(devCmd, deployCmd)
	for _, c := range []*cobra.Command{policyCmd, allowCmd, denyCmd} {
		c.GroupID = clicopy.GroupPolicy
	}
	rootCmd.AddCommand(policyCmd, allowCmd, denyCmd, modelCmd, credentialCmd)
	versionCmd.Short = clicopy.VersionShort
	rootCmd.AddCommand(statusCmd, doctorCmd, logsCmd, connectCmd, versionCmd)

	for _, f := range []string{"namespace", "kubeconfig"} {
		_ = rootCmd.PersistentFlags().MarkHidden(f)
	}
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

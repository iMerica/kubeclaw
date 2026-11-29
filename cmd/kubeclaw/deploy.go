package main

import (
	"os"
	"os/signal"
	"syscall"
	"time"

	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	clideploy "github.com/iMerica/kubeclaw/internal/cli/deploy"
	"github.com/spf13/cobra"
)

var deployOpts clideploy.Options

var deployCmd = &cobra.Command{
	Use:          clicopy.DeployUse,
	Short:        clicopy.DeployShort,
	Long:         clicopy.DeployLong,
	GroupID:      clicopy.GroupCore,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		o := deployOpts
		o.Verbose = verbose
		o.Kubeconfig = kubeconfig
		if cmd.Flags().Changed("namespace") {
			o.Namespace = namespace
		}
		return clideploy.Run(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), o)
	},
}

func init() {
	f := deployCmd.Flags()
	f.StringVarP(&deployOpts.File, "file", "f", clicopy.DefaultFile, clicopy.FlagFile)
	f.BoolVar(&deployOpts.DryRun, "dry-run", false, clicopy.FlagDryRun)
	f.StringVar(&deployOpts.Context, "context", "", clideploy.FlagContext)
	f.BoolVar(&deployOpts.Wait, "wait", true, clideploy.FlagWait)
	f.BoolVar(&deployOpts.Delete, "delete", false, clideploy.FlagDelete)
	f.DurationVar(&deployOpts.Timeout, "timeout", 10*time.Minute, clideploy.FlagTimeout)
}

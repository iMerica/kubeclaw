package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	"github.com/iMerica/kubeclaw/internal/cli/diag"
	"github.com/spf13/cobra"
)

func diagCommand(use, short, long string, run func(context.Context, io.Writer, io.Writer, diag.Options) error) (*cobra.Command, *diag.Options) {
	var opts diag.Options
	c := &cobra.Command{
		Use: use, Short: short, Long: long, GroupID: clicopy.GroupOps,
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			o := opts
			o.Verbose, o.Kubeconfig = verbose, kubeconfig
			if cmd.Flags().Changed("namespace") {
				o.Namespace = namespace
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return run(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), o)
		},
	}
	f := c.Flags()
	f.StringVarP(&opts.File, "file", "f", diag.DefaultCfgFile, diag.FlagFileUsage)
	f.StringVar(&opts.Context, "context", "", diag.FlagContext)
	f.BoolVar(&opts.Advanced, "advanced", false, diag.FlagAdvanced)
	return c, &opts
}

var statusCmd, statusOptions = diagCommand(diag.StatusUse, diag.StatusShort, diag.StatusLong, diag.Status)

func init() { statusCmd.Flags().BoolVar(&statusOptions.Deployed, "deployed", false, diag.FlagDeployed) }

package main

import (
	"os"
	"os/signal"
	"syscall"
	"time"

	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	clidev "github.com/iMerica/kubeclaw/internal/cli/dev"
	"github.com/spf13/cobra"
)

var devOpts clidev.Options

var devCmd = &cobra.Command{
	Use:          clicopy.DevUse,
	Short:        clicopy.DevShort,
	Long:         clicopy.DevLong,
	GroupID:      clicopy.GroupCore,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		o := devOpts
		o.Verbose = verbose
		return clidev.Run(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), o)
	},
}

func init() {
	f := devCmd.Flags()
	f.StringVarP(&devOpts.File, "file", "f", clicopy.DefaultFile, clicopy.FlagFile)
	f.BoolVar(&devOpts.Init, "init", false, clidev.FlagInit)
	f.BoolVar(&devOpts.Wait, "wait", true, clidev.FlagWait)
	f.BoolVar(&devOpts.Down, "down", false, clidev.FlagDown)
	f.DurationVar(&devOpts.Timeout, "timeout", 5*time.Minute, clidev.FlagTimeout)
	f.StringVar(&devOpts.ModelEndpoint, "model-endpoint", "", clidev.FlagModelEndpoint)
}

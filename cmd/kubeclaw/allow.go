package main

import (
	clipolicy "github.com/iMerica/kubeclaw/internal/cli/policy"
	"github.com/spf13/cobra"
)

var allowOpts clipolicy.Options

var allowCmd = &cobra.Command{
	Use:          clipolicy.AllowUse,
	Short:        clipolicy.AllowShort,
	Long:         clipolicy.AllowLong,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return clipolicy.Allow(cmd.OutOrStdout(), args[0], allowOpts)
	},
}

func init() { addPolicyFlags(allowCmd, &allowOpts, true) }

// addPolicyFlags registers the shared egress policy flags.
func addPolicyFlags(c *cobra.Command, o *clipolicy.Options, dryRun bool) {
	c.Flags().StringVarP(&o.File, "file", "f", clipolicy.DefaultFile, clipolicy.FlagFile)
	c.Flags().IntVar(&o.Port, "port", 0, clipolicy.FlagPort)
	c.Flags().StringVar(&o.Protocol, "protocol", "", clipolicy.FlagProtocol)
	if dryRun {
		c.Flags().BoolVar(&o.DryRun, "dry-run", false, clipolicy.FlagDryRun)
	}
}

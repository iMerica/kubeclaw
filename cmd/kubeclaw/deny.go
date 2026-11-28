package main

import (
	clipolicy "github.com/iMerica/kubeclaw/internal/cli/policy"
	"github.com/spf13/cobra"
)

var denyOpts clipolicy.Options

var denyCmd = &cobra.Command{
	Use:          clipolicy.DenyUse,
	Short:        clipolicy.DenyShort,
	Long:         clipolicy.DenyLong,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return clipolicy.Deny(cmd.OutOrStdout(), args[0], denyOpts)
	},
}

func init() { addPolicyFlags(denyCmd, &denyOpts, true) }

package main

import (
	clipolicy "github.com/iMerica/kubeclaw/internal/cli/policy"
	"github.com/spf13/cobra"
)

var (
	policyListOpts  clipolicy.Options
	policyCheckOpts clipolicy.Options
)

var policyCmd = &cobra.Command{
	Use:   clipolicy.PolicyUse,
	Short: clipolicy.PolicyShort,
	Long:  clipolicy.PolicyLong,
}

var policyListCmd = &cobra.Command{
	Use:          clipolicy.ListUse,
	Short:        clipolicy.ListShort,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return clipolicy.List(cmd.OutOrStdout(), policyListOpts)
	},
}

var policyCheckCmd = &cobra.Command{
	Use:          clipolicy.CheckUse,
	Short:        clipolicy.CheckShort,
	Long:         clipolicy.CheckLong,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return clipolicy.Check(cmd.OutOrStdout(), args[0], policyCheckOpts)
	},
}

func init() {
	policyListCmd.Flags().StringVarP(&policyListOpts.File, "file", "f", clipolicy.DefaultFile, clipolicy.FlagFile)
	addPolicyFlags(policyCheckCmd, &policyCheckOpts, false)
	policyCmd.AddCommand(policyListCmd, policyCheckCmd)
}

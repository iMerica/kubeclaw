package main

import (
	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	clicred "github.com/iMerica/kubeclaw/internal/cli/credential"
	"github.com/spf13/cobra"
)

var credSet clicred.SetOptions

var credentialCmd = &cobra.Command{
	Use:          clicred.Use,
	Short:        clicred.Short,
	Long:         clicred.Long,
	GroupID:      clicopy.GroupPolicy,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return clicred.List(cmd.OutOrStdout(), credSet.Options)
	},
}

var credentialListCmd = &cobra.Command{
	Use: clicred.ListUse, Short: clicred.ListShort, Args: cobra.NoArgs, SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return clicred.List(cmd.OutOrStdout(), credSet.Options)
	},
}

var credentialShowCmd = &cobra.Command{
	Use: clicred.ShowUse, Short: clicred.ShowShort, Args: cobra.ExactArgs(1), SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return clicred.Show(cmd.OutOrStdout(), args[0], credSet.Options)
	},
}

var credentialSetCmd = &cobra.Command{
	Use: clicred.SetUse, Short: clicred.SetShort, Long: clicred.SetLong, Args: cobra.ExactArgs(1), SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return clicred.Set(cmd.OutOrStdout(), args[0], credSet)
	},
}

var credentialRemoveCmd = &cobra.Command{
	Use: clicred.RemoveUse, Short: clicred.RemoveShort, Args: cobra.ExactArgs(1), SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return clicred.Remove(cmd.OutOrStdout(), args[0], credSet.Options)
	},
}

func init() {
	credentialCmd.PersistentFlags().StringVarP(&credSet.File, "file", "f", clicopy.DefaultFile, clicred.FlagFile)
	for _, c := range []*cobra.Command{credentialSetCmd, credentialRemoveCmd} {
		c.Flags().BoolVar(&credSet.DryRun, "dry-run", false, clicred.FlagDryRun)
	}
	f := credentialSetCmd.Flags()
	f.StringVar(&credSet.Secret, "secret", "", clicred.FlagSecret)
	f.StringVar(&credSet.Key, "key", "", clicred.FlagKey)
	f.StringVar(&credSet.Expose, "expose", "mediated", clicred.FlagExpose)
	f.StringSliceVar(&credSet.Hosts, "host", nil, clicred.FlagHost)
	f.StringVar(&credSet.Header, "header", "", clicred.FlagHeader)
	f.StringVar(&credSet.Prefix, "prefix", "", clicred.FlagPrefix)
	f.StringVar(&credSet.Env, "env", "", clicred.FlagEnv)
	f.BoolVar(&credSet.UnsafeEnv, "unsafe-allow-env", false, clicred.FlagUnsafeEnv)
	credentialCmd.AddCommand(credentialListCmd, credentialShowCmd, credentialSetCmd, credentialRemoveCmd)
}

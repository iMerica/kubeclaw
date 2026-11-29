package main

import (
	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	climodel "github.com/iMerica/kubeclaw/internal/cli/model"
	"github.com/spf13/cobra"
)

var (
	modelFile, modelProvider, modelName string
	modelAllowed                         []string
	modelUnsafeDirect, modelDryRun       bool
)

var modelCmd = &cobra.Command{
	Use:          climodel.Use,
	Short:        climodel.Short,
	Long:         climodel.Long,
	GroupID:      clicopy.GroupPolicy,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return climodel.Show(cmd.OutOrStdout(), modelFile)
	},
}

var modelSetCmd = &cobra.Command{
	Use:          climodel.SetUse,
	Short:        climodel.SetShort,
	Long:         climodel.SetLong,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		o := climodel.Options{File: modelFile, DryRun: modelDryRun}
		f := cmd.Flags()
		if f.Changed("provider") {
			o.Provider = &modelProvider
		}
		if f.Changed("model") {
			o.Model = &modelName
		}
		if f.Changed("allowed-model") {
			o.Allowed = &modelAllowed
		}
		if f.Changed("unsafe-direct-egress") {
			o.UnsafeDirect = &modelUnsafeDirect
		}
		return climodel.Set(cmd.OutOrStdout(), o)
	},
}

func init() {
	modelCmd.PersistentFlags().StringVarP(&modelFile, "file", "f", clicopy.DefaultFile, climodel.FlagFile)
	f := modelSetCmd.Flags()
	f.StringVar(&modelProvider, "provider", "", climodel.FlagProvider)
	f.StringVar(&modelName, "model", "", climodel.FlagModel)
	f.StringSliceVar(&modelAllowed, "allowed-model", nil, climodel.FlagAllowed)
	f.BoolVar(&modelUnsafeDirect, "unsafe-direct-egress", false, climodel.FlagUnsafeDirect)
	f.BoolVar(&modelDryRun, "dry-run", false, climodel.FlagDryRun)
	modelCmd.AddCommand(modelSetCmd)
}

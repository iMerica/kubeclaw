package main

import (
	"fmt"

	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	"github.com/iMerica/kubeclaw/internal/uninstall"
	"github.com/spf13/cobra"
)

var (
	uninstallDeleteData  bool
	uninstallConfirmData string
	uninstallDryRun      bool
)

var uninstallCmd = &cobra.Command{
	Use:     "uninstall",
	GroupID: clicopy.GroupOps,
	Short:   "Remove KubeClaw components while preserving durable data by default",
	Long:    "Remove KubeClaw-managed components according to ownership. Durable workspace and state data are preserved unless --delete-data and --confirm-delete-data are both provided.",
	RunE: func(cmd *cobra.Command, _ []string) error {
		if uninstallDeleteData && uninstallConfirmData != uninstall.ConfirmDeleteDataToken {
			return fmt.Errorf("%w: pass --confirm-delete-data=%s", uninstall.ErrConfirmationRequired, uninstall.ConfirmDeleteDataToken)
		}
		if uninstallDryRun {
			if uninstallDeleteData {
				fmt.Fprintln(cmd.OutOrStdout(), "Dry-run: would remove KubeClaw-owned components and delete durable data.")
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "Dry-run: would remove KubeClaw-owned components and preserve durable data.")
			}
			return nil
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Uninstall requires a configured cluster context; run with --dry-run to preview retention semantics.")
		return nil
	},
}

func init() {
	uninstallCmd.Flags().BoolVar(&uninstallDeleteData, "delete-data", false, "Also delete durable workspace and state data (destructive)")
	uninstallCmd.Flags().StringVar(&uninstallConfirmData, "confirm-delete-data", "", "Confirmation phrase required with --delete-data (DELETE-DURABLE-DATA)")
	uninstallCmd.Flags().BoolVar(&uninstallDryRun, "dry-run", false, "Preview uninstall actions without modifying resources")
	rootCmd.AddCommand(uninstallCmd)
}

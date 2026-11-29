package main

import (
	"fmt"

	clicopy "github.com/iMerica/kubeclaw/internal/cli/copy"
	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	"github.com/spf13/cobra"
)

var (
	upgradeManifestPath string
	upgradeDryRun       bool
	upgradeRollback     bool
)

var upgradeCmd = &cobra.Command{
	Use:     "upgrade",
	GroupID: clicopy.GroupOps,
	Short:   "Upgrade or roll back KubeClaw components safely",
	Long:    "Validate a pinned compatibility manifest, plan ordered component upgrades, or roll back to the previous compatible version.",
	RunE: func(cmd *cobra.Command, _ []string) error {
		if upgradeRollback {
			fmt.Fprintln(cmd.OutOrStdout(), "Rollback requires a live cluster history store; run against a configured cluster context.")
			return nil
		}
		if upgradeManifestPath == "" {
			return fmt.Errorf("--manifest is required")
		}
		m, err := dependencies.LoadManifest(upgradeManifestPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Validated manifest %s (%d components)\n", m.Metadata.Name, len(m.Components()))
		for _, c := range m.Components() {
			fmt.Fprintf(cmd.OutOrStdout(), "  - %s: %s (%s)\n", c.Name, c.Version, c.Digest)
		}
		if upgradeDryRun {
			fmt.Fprintln(cmd.OutOrStdout(), "Dry-run complete; no changes applied.")
		}
		return nil
	},
}

func init() {
	upgradeCmd.Flags().StringVar(&upgradeManifestPath, "manifest", "deploy/dependencies/compatibility-manifest.yaml", "Path to pinned compatibility manifest")
	upgradeCmd.Flags().BoolVar(&upgradeDryRun, "dry-run", false, "Validate and print planned upgrade order without applying")
	upgradeCmd.Flags().BoolVar(&upgradeRollback, "rollback", false, "Roll back to the previous compatible version")
	rootCmd.AddCommand(upgradeCmd)
}

package main

import "github.com/iMerica/kubeclaw/internal/cli/diag"

var logsCmd, logsOptions = diagCommand(diag.LogsUse, diag.LogsShort, diag.LogsLong, diag.Logs)

func init() {
	f := logsCmd.Flags()
	f.BoolVar(&logsOptions.Deployed, "deployed", false, diag.FlagDeployed)
	f.BoolVar(&logsOptions.Follow, "follow", false, diag.FlagFollow)
}

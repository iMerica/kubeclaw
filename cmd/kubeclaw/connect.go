package main

import "github.com/iMerica/kubeclaw/internal/cli/diag"

var connectCmd, connectOptions = diagCommand(diag.ConnectUse, diag.ConnectShort, diag.ConnectLong, diag.Connect)

func init() {
	f := connectCmd.Flags()
	f.IntVar(&connectOptions.Port, "port", 18789, diag.FlagPort)
	f.BoolVar(&connectOptions.Wait, "wait", true, diag.FlagConnWait)
}

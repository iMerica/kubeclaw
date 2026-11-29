package main

import "github.com/iMerica/kubeclaw/internal/cli/diag"

var doctorCmd, doctorOptions = diagCommand(diag.DoctorUse, diag.DoctorShort, diag.DoctorLong, diag.Doctor)

func init() {
	f := doctorCmd.Flags()
	f.BoolVar(&doctorOptions.Deployed, "deployed", false, diag.FlagDeployed)
}

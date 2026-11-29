// Package local is the W3-P07 local backend end-to-end gate. The composed stack lives in
// internal/backend/docker/local; these aliases keep the gate unchanged.
package local

import dockerlocal "github.com/iMerica/kubeclaw/internal/backend/docker/local"

type (
	StackConfig = dockerlocal.StackConfig
	Stack       = dockerlocal.Stack
	UpResult    = dockerlocal.UpResult
)

var (
	NewStack     = dockerlocal.NewStack
	WorkloadDirs = dockerlocal.WorkloadDirs
)
var WithoutBrowser = dockerlocal.WithoutBrowser

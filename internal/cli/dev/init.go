package dev

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// ModelKeyEnv is the host env var the starter config's model credential resolves from
// (secretRef openai/api-key, local env resolver). The value never enters the sandbox.
const ModelKeyEnv = "KUBECLAW_SECRET_OPENAI_API_KEY"

// starterConfig is the --init config: local, default deny, one allowed host (the model
// provider), the model key mediated. Local runs have no model gateway, so it opts in to the
// audited unsafe direct route.
const starterConfig = `# KubeClaw runs one OpenClaw workload with the policy below.
apiVersion: kubeclaw.ai/v1alpha1
kind: KubeClawWorkload
metadata:
  name: personal
spec:
  runtime:
    target: local
  model:
    provider: openai
    model: gpt-5.4-mini
    gateway:
      # UNSAFE: local runs have no model gateway, so model calls go straight to the
      # provider with no model policy (allowed models, rate limits). Audited. The key
      # stays mediated: OpenClaw only sees a placeholder.
      unsafeAllowDirectEgress: true
  isolation:
    level: sandboxed
  persistence:
    enabled: true
    size: 20Gi
    retention: retain
  network:
    default: deny
    allow:
      - host: api.openai.com
        port: 443
        protocol: https
  credentials:
    openai:
      source:
        secretRef:
          name: openai
          key: api-key
      expose: mediated
      env: KUBECLAW_MODEL_GATEWAY_TOKEN
      hosts:
        - api.openai.com
      inject:
        location: header
        header: Authorization
        prefix: 'Bearer '
  tools:
    shell: true
    browser: true
    git: true
`

func writeInit(out, errw io.Writer, path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		fmt.Fprintln(errw, WarnConfigExists(path))
		return nil
	}
	if err != nil {
		return fail(ExitFailure, ErrWriteConfig(path, err), err)
	}
	if _, err := f.WriteString(starterConfig); err != nil {
		_ = f.Close()
		return fail(ExitFailure, ErrWriteConfig(path, err), err)
	}
	if err := f.Close(); err != nil {
		return fail(ExitFailure, ErrWriteConfig(path, err), err)
	}
	fmt.Fprintln(out, InitDone(path, ModelKeyEnv))
	return nil
}

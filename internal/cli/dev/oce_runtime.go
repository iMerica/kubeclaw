package dev

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const (
	oceRepoURL             = "https://github.com/openclaw/openclaw-enterprise.git"
	ocePinnedCommit        = "139c81c2b30a4f5aa157afec986947cc7e58ec85"
	oceDefaultURL          = "https://127.0.0.1:8443"
	oceHealthURL           = "http://127.0.0.1:3000/api/auth/session"
	oceDefaultRuntimeImage = "ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1"
)

func isOCERunning(ctx context.Context) bool {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, oceHealthURL, nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode < 500
}

// ensureOCEControlPlane clones/pins OpenClaw Enterprise at ocePinnedCommit,
// builds the occ CLI, and runs `occ dev up` if OCE is not already running.
func ensureOCEControlPlane(ctx context.Context, baseDir string, out io.Writer) (string, error) {
	if isOCERunning(ctx) {
		if out != nil {
			fmt.Fprintln(out, "  OpenClaw Enterprise control plane already running.")
		}
		return oceDefaultURL, nil
	}
	srcDir := filepath.Join(baseDir, "oce-src")
	binPath := filepath.Join(srcDir, "bin", "occ")

	if _, err := os.Stat(filepath.Join(srcDir, ".git")); os.IsNotExist(err) {
		if out != nil {
			fmt.Fprintf(out, "  Cloning OpenClaw Enterprise (%s)...\n", ocePinnedCommit[:12])
		}
		if err := runCmd(ctx, "", out, "git", "clone", "--depth", "1", oceRepoURL, srcDir); err != nil {
			return "", fmt.Errorf("clone openclaw-enterprise: %w", err)
		}
	}

	if _, err := os.Stat(binPath); os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(binPath), 0o700); err != nil {
			return "", err
		}
		if out != nil {
			fmt.Fprintln(out, "  Building OpenClaw Enterprise CLI (occ)...")
		}
		if err := runCmd(ctx, srcDir, out, "go", "build", "-trimpath", "-o", binPath, "./cmd/occ"); err != nil {
			return "", fmt.Errorf("build occ: %w", err)
		}
	}

	runtimeImg := os.Getenv("OCC_DOCKER_RUNTIME_IMAGE")
	if runtimeImg == "" {
		runtimeImg = oceDefaultRuntimeImage
	}
	if err := runCmd(ctx, "", nil, "docker", "image", "inspect", runtimeImg); err != nil {
		if out != nil {
			fmt.Fprintf(out, "  Pulling OpenClaw runtime image (%s)...\n", runtimeImg)
		}
		if pullErr := runCmd(ctx, "", out, "docker", "pull", runtimeImg); pullErr != nil {
			return "", fmt.Errorf("pull runtime image %s: %w", runtimeImg, pullErr)
		}
	}

	if out != nil {
		fmt.Fprintln(out, "  Starting OpenClaw Enterprise control plane (occ dev up)...")
	}
	if err := runCmd(ctx, srcDir, out, binPath, "dev", "up"); err != nil {
		return "", fmt.Errorf("occ dev up: %w", err)
	}
	return oceDefaultURL, nil
}

// downOCEControlPlane stops the local OpenClaw Enterprise stack via `occ dev down`.
func downOCEControlPlane(ctx context.Context, baseDir string, out io.Writer) error {
	srcDir := filepath.Join(baseDir, "oce-src")
	binPath := filepath.Join(srcDir, "bin", "occ")
	if _, err := os.Stat(binPath); os.IsNotExist(err) {
		return nil
	}
	return runCmd(ctx, srcDir, out, binPath, "dev", "down")
}

func runCmd(ctx context.Context, dir string, out io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	env := append(os.Environ(),
		"OCC_DEVELOPMENT_CONTROL_PLANE=compose",
		"OCC_DEVELOPMENT_COMPUTE_DRIVER=docker",
	)
	if os.Getenv("OCC_DOCKER_RUNTIME_IMAGE") == "" {
		env = append(env, "OCC_DOCKER_RUNTIME_IMAGE="+oceDefaultRuntimeImage)
	}
	cmd.Env = env
	if out != nil {
		cmd.Stdout = out
		cmd.Stderr = out
	}
	return cmd.Run()
}

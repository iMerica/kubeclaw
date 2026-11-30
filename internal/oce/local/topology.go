package local

import (
	"errors"
	"fmt"
	"strings"
)

const (
	LocalTopologyMode   = "minimal-single-dev"
	LocalComputeDriver  = "kubeclaw-docker-sandbox"
	DefaultLocalAPIAddr = "127.0.0.1:18791"
)

var (
	// ErrInvalidLocalTopology is returned when local OCE topology violates the
	// universal OCE contract (e.g., attempting a vanilla OpenClaw fallback).
	ErrInvalidLocalTopology = errors.New("invalid local OCE topology")
)

// Topology describes the minimal single-developer local OCE control-plane
// topology used by kubeclaw dev.
type Topology struct {
	Mode                 string   `json:"mode"`
	ComputeDriver        string   `json:"computeDriver"`
	OCECommit            string   `json:"oceCommit"`
	APIAddr              string   `json:"apiAddr"`
	StateDir             string   `json:"stateDir"`
	Components           []string `json:"components"`
	AllowVanillaFallback bool     `json:"allowVanillaFallback"`
}

// DefaultTopology returns the smallest supported local OCE topology.
func DefaultTopology(stateDir string) Topology {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = ".kubeclaw/oce-local"
	}
	return Topology{
		Mode:                 LocalTopologyMode,
		ComputeDriver:        LocalComputeDriver,
		OCECommit:            "139c81c2b30a4f5aa157afec986947cc7e58ec85",
		APIAddr:              DefaultLocalAPIAddr,
		StateDir:             stateDir,
		Components:           []string{"occ-api", "occ-worker", "postgres-local"},
		AllowVanillaFallback: false,
	}
}

// Validate enforces that local mode runs the documented OCE topology with no
// hidden vanilla OpenClaw fallback and loopback-only binding.
func (t Topology) Validate() error {
	if t.AllowVanillaFallback {
		return fmt.Errorf("%w: vanilla OpenClaw fallback is forbidden (ADR-022)", ErrInvalidLocalTopology)
	}
	if t.Mode != LocalTopologyMode {
		return fmt.Errorf("%w: unsupported mode %q (want %q)", ErrInvalidLocalTopology, t.Mode, LocalTopologyMode)
	}
	if t.ComputeDriver != LocalComputeDriver {
		return fmt.Errorf("%w: unsupported computeDriver %q (want %q)", ErrInvalidLocalTopology, t.ComputeDriver, LocalComputeDriver)
	}
	if !strings.HasPrefix(t.APIAddr, "127.0.0.1:") && !strings.HasPrefix(t.APIAddr, "localhost:") {
		return fmt.Errorf("%w: local OCE API must bind loopback only, got %q", ErrInvalidLocalTopology, t.APIAddr)
	}
	if len(t.Components) == 0 {
		return fmt.Errorf("%w: components list is empty", ErrInvalidLocalTopology)
	}
	return nil
}

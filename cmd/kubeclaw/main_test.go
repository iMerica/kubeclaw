package main

import (
	"bytes"
	"errors"
	"regexp"
	"testing"

	"github.com/iMerica/kubeclaw/internal/cli/surface"
	"github.com/iMerica/kubeclaw/internal/config"
	"github.com/spf13/cobra"
)

func TestRootCommandSurface(t *testing.T) {
	visible := map[string]bool{}
	hidden := map[string]bool{}
	for _, c := range rootCmd.Commands() {
		if c.Hidden {
			hidden[c.Name()] = true
		} else {
			visible[c.Name()] = true
		}
	}
	for _, name := range []string{"dev", "deploy", "policy", "allow", "deny", "model", "credential", "status", "doctor", "version"} {
		if !visible[name] {
			t.Errorf("expected visible command %q", name)
		}
	}
	for _, name := range []string{"install", "update", "destroy", "logs", "shell", "skillstack", "skillstack:add", "skillstack:remove", "skillstack:list"} {
		if !hidden[name] {
			t.Errorf("expected obsolete command %q to be hidden", name)
		}
	}
	for _, c := range obsoleteCommands() {
		if c.Deprecated == "" {
			t.Errorf("obsolete command %q has no deprecation notice", c.Name())
		}
	}
}

// backendNouns must never appear in normal (non-hidden) help output.
var backendNouns = regexp.MustCompile(`(?i)\b(sbx|substrate|actors?|atespaces?|egresspolic(y|ies)|helm|releases?|workerpools?|runtimeclass(es)?|gvisor|kubectl|statefulset|pods?)\b`)

func helpText(t *testing.T, c *cobra.Command) string {
	t.Helper()
	var buf bytes.Buffer
	c.SetOut(&buf)
	c.SetErr(&buf)
	if err := c.Help(); err != nil {
		t.Fatalf("help for %q: %v", c.CommandPath(), err)
	}
	c.SetOut(nil)
	c.SetErr(nil)
	return buf.String()
}

func TestNormalHelpHasNoBackendNouns(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		if m := backendNouns.FindAllString(helpText(t, c), -1); len(m) > 0 {
			t.Errorf("help for %q exposes backend nouns: %v", c.CommandPath(), m)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)
}

func TestBackendNounDetector(t *testing.T) {
	for _, s := range []string{"Helm release", "sbx sandbox", "Agent Substrate Actor", "EgressPolicy", "atespace"} {
		if !backendNouns.MatchString(s) {
			t.Errorf("detector missed %q", s)
		}
	}
}

func TestUnimplementedCommandsFailClosed(t *testing.T) {
	for _, name := range []string{"dev", "deploy", "model", "credential"} {
		c, _, err := rootCmd.Find([]string{name})
		if err != nil {
			t.Fatalf("find %q: %v", name, err)
		}
		err = c.RunE(c, nil)
		if !errors.Is(err, surface.ErrNotAvailable) {
			t.Errorf("%q: err = %v, want ErrNotAvailable", name, err)
		}
		var ec interface{ ExitCode() int }
		if !errors.As(err, &ec) || ec.ExitCode() == 0 {
			t.Errorf("%q: want non-zero exit code", name)
		}
	}
}

func TestRootCommandPersistentFlagDefaults(t *testing.T) {
	nsFlag := rootCmd.PersistentFlags().Lookup("namespace")
	if nsFlag == nil || nsFlag.DefValue != config.DefaultNamespace || !nsFlag.Hidden {
		t.Fatalf("namespace flag: %+v", nsFlag)
	}
	relFlag := rootCmd.PersistentFlags().Lookup("release")
	if relFlag == nil || relFlag.DefValue != config.DefaultRelease || !relFlag.Hidden {
		t.Fatalf("release flag: %+v", relFlag)
	}
}

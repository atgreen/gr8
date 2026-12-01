// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInPodConfig(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	must(t, os.WriteFile(policy, []byte(`{"home":{"readWrite":[".claude"],"readOnly":[".agents"]},
		"env":{"CI":"1"},"hosts":["api.anthropic.com"]}`), 0o600))
	environ := []string{"HOME=/home/agent", "PATH=/usr/bin", "GR8_AGENT_CONTEXT=stale"}
	config, err := InPodConfig([]string{"--cwd", "/home/agent/work", "--policy", policy, "--rw", "/scratch",
		"--", "claude", "fix it"}, environ)
	if err != nil {
		t.Fatal(err)
	}
	if config.Cwd != "/home/agent/work" || config.Home != "/home/agent" {
		t.Errorf("cwd %q home %q", config.Cwd, config.Home)
	}
	// The policy's home paths are relative to $HOME; a flag's are as given.
	if !slices.Equal(config.ReadWrite, []string{"/home/agent/.claude", "/scratch"}) ||
		!slices.Equal(config.ReadOnly, []string{"/home/agent/.agents"}) {
		t.Errorf("rw %v ro %v", config.ReadWrite, config.ReadOnly)
	}
	env := strings.Join(config.Env, "\n")
	if !strings.Contains(env, "PATH=/usr/bin") || !strings.Contains(env, "CI=1") {
		t.Errorf("env lost the container's or the policy's variables:\n%s", env)
	}
	// The context is gr8's, once, for a wrapper to pass on.
	if strings.Count(env, "GR8_AGENT_CONTEXT=") != 1 || strings.Contains(env, "GR8_AGENT_CONTEXT=stale") ||
		!strings.Contains(env, "You are running inside gr8") {
		t.Errorf("GR8_AGENT_CONTEXT:\n%s", env)
	}
	// A known agent is told directly, as on a laptop.
	if config.Command[0] != "claude" || config.Command[1] != "--append-system-prompt" ||
		!strings.Contains(config.Command[2], "in a Pod") || config.Command[3] != "fix it" {
		t.Errorf("command %q", config.Command)
	}
}

func TestInPodConfigDefaultsAndRefusals(t *testing.T) {
	cwd, err := os.Getwd()
	must(t, err)
	config, err := InPodConfig([]string{"--", "sh"}, []string{"HOME=/root"})
	if err != nil || config.Cwd != cwd || config.Home != "/root" || !slices.Equal(config.Command, []string{"sh"}) {
		t.Errorf("defaults: %+v, %v", config, err)
	}
	dir := t.TempDir()
	hide := filepath.Join(dir, "hide.json")
	must(t, os.WriteFile(hide, []byte(`{"hide":[".env"]}`), 0o600))
	climb := filepath.Join(dir, "climb.json")
	must(t, os.WriteFile(climb, []byte(`{"home":{"readWrite":["../etc"]}}`), 0o600))
	for _, args := range [][]string{
		{"sh"},                            // no --
		{"--"},                            // no command
		{"--cwd", "relative", "--", "sh"}, // not absolute
		{"--frobnicate", "x", "--", "sh"}, // unknown
		{"--policy", hide, "--", "sh"},    // hide needs the laptop's view
		{"--policy", climb, "--", "sh"},   // out of $HOME
		{"--policy", filepath.Join(dir, "absent"), "--", "sh"},
	} {
		if _, err := InPodConfig(args, []string{"HOME=/home/agent"}); err == nil {
			t.Errorf("%q: accepted", args)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestInstallCopiesGr8(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "gr8-built")
	must(t, os.WriteFile(source, []byte("#!/bin/true\n"), 0o700))
	target := filepath.Join(dir, "opt")
	must(t, os.Mkdir(target, 0o755))
	if err := installFrom(source, target); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(target, "gr8"))
	if err != nil {
		t.Fatal(err)
	}
	// Anyone may run it, no one but its owner write it.
	if info.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
	if got, _ := os.ReadFile(filepath.Join(target, "gr8")); string(got) != "#!/bin/true\n" {
		t.Errorf("copied %q", got)
	}
	// Again, over the first copy: a restarted Pod's init container runs it again.
	if err := installFrom(source, target); err != nil {
		t.Fatal(err)
	}
	if err := installFrom(source, filepath.Join(dir, "absent")); err == nil {
		t.Error("installed into a directory that isn't there")
	}
}

package client

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePolicyReadsItsRunScripts(t *testing.T) {
	policy, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  run:\n    before: git worktree add ../wt\n    after: |\n      notify-send done\n"))
	if err != nil {
		t.Fatal(err)
	}
	if policy.Spec.Run.Before != "git worktree add ../wt" || policy.Spec.Run.After != "notify-send done\n" {
		t.Errorf("run %+v", policy.Spec.Run)
	}
	if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec: {run: {during: x}}\n")); err == nil {
		t.Error("an unknown run script was accepted")
	}
}

func TestARunScriptRunsOnTheHostWithTheRunsFacts(t *testing.T) {
	dir := t.TempDir()
	facts := RunFacts{Command: "claude", Run: "gr8-claude-x1", Dir: dir, Exit: 3}
	status, err := runScript(context.Background(), `printf '%s %s %s %s' "$GR8_COMMAND" "$GR8_RUN" "$GR8_DIR" "$GR8_EXIT" > seen; pwd > where`, facts, true)
	if err != nil || status != 0 {
		t.Fatalf("status %d, %v", status, err)
	}
	seen, _ := os.ReadFile(filepath.Join(dir, "seen"))
	if string(seen) != "claude gr8-claude-x1 "+dir+" 3" {
		t.Errorf("the script saw %q", seen)
	}
	where, _ := os.ReadFile(filepath.Join(dir, "where"))
	if strings.TrimSpace(string(where)) != dir {
		t.Errorf("the script ran in %q", where)
	}
	// Before the command there is no exit status to give.
	if _, err := runScript(context.Background(), `printf '%s' "${GR8_EXIT-unset}" > seen`, facts, false); err != nil {
		t.Fatal(err)
	}
	if seen, _ := os.ReadFile(filepath.Join(dir, "seen")); string(seen) != "unset" {
		t.Errorf("before the command, GR8_EXIT = %q", seen)
	}
	if status, err := runScript(context.Background(), "exit 7", facts, false); err != nil || status != 7 {
		t.Errorf("a failing script: status %d, %v", status, err)
	}
}

func TestApprovingAProjectPolicySaysItRunsCommandsOutsideTheSandbox(t *testing.T) {
	var prompts []string
	ask := func(prompt string) bool { prompts = append(prompts, prompt); return true }
	plain := "apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec: {hosts: [a.b]}\n"
	scripted := "apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec: {run: {before: make setup}}\n"
	if err := ApprovePolicy(PolicyFile{Path: "/work/.gr8/a.yaml"}, []byte(plain), t.TempDir(), ask); err != nil {
		t.Fatal(err)
	}
	if err := ApprovePolicy(PolicyFile{Path: "/work/.gr8/b.yaml"}, []byte(scripted), t.TempDir(), ask); err != nil {
		t.Fatal(err)
	}
	const warning = "outside the sandbox"
	if len(prompts) != 2 || strings.Contains(prompts[0], warning) || !strings.Contains(prompts[1], warning) {
		t.Errorf("prompts %q", prompts)
	}
}

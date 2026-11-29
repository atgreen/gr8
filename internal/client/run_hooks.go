package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
)

// RunFacts are what a policy's run scripts are told about the run, in GR8_*
// variables.
type RunFacts struct {
	Command string // GR8_COMMAND: the command's name
	Run     string // GR8_RUN: the run's Pod
	Dir     string // GR8_DIR: the working directory, where the script runs
	Exit    int    // GR8_EXIT: the command's exit status, for an after script
}

// runScript runs script with /bin/sh -c on the host, in facts.Dir, with the user's
// environment and the run's facts, GR8_EXIT only when exited is true. Its output
// is the terminal's; its input is empty, since the terminal's keys belong to gr8.
// It returns the script's exit status, and an error only when it couldn't run.
func runScript(ctx context.Context, script string, facts RunFacts, exited bool) (int, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	cmd.Dir = facts.Dir
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), "GR8_COMMAND="+facts.Command, "GR8_RUN="+facts.Run, "GR8_DIR="+facts.Dir)
	if exited {
		cmd.Env = append(cmd.Env, fmt.Sprintf("GR8_EXIT=%d", facts.Exit))
	}
	err := cmd.Run()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, err
}

// scriptFailure says why a run script failed: its error, or its exit status.
func scriptFailure(status int, err error) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("exit %d", status)
}

// runWarning is what approving raw, a policy, also approves: commands that run
// outside the sandbox. Empty when it has none, or doesn't parse (and so won't run).
func runWarning(raw []byte) string {
	policy, err := ParsePolicy(raw)
	if err != nil || (policy.Spec.Run.Before == "" && policy.Spec.Run.After == "") {
		return ""
	}
	warning := "Its run scripts run on your machine, as you, outside the sandbox:\n"
	for _, script := range []struct{ name, text string }{{"before", policy.Spec.Run.Before}, {"after", policy.Spec.Run.After}} {
		if script.text != "" {
			// Quoted, so the script is shown exactly, one line however many it has.
			warning += fmt.Sprintf("  %s: %s\n", script.name, strconv.Quote(script.text))
		}
	}
	return warning
}

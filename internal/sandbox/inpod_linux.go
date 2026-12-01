// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"os"
	"os/exec"
	"os/signal"
	"slices"

	"golang.org/x/sys/unix"
)

// InPod runs config's command as a container's first process (multigr8-1uy.5), for
// a Pod gr8 didn't make, such as a multigr8 session's: the container is already the
// sandbox's view, and gr8s already fences its network and credentials from the run's
// Gr8Run, so of a laptop run's chain only confine remains. The command is confined
// by Landlock to config's paths. As PID 1 must, InPod passes signals on to the
// command and reaps every process that ends, its own or orphaned, and it exits with
// the command's status, 128+N for death by signal N.
func InPod(config Config) int {
	status, _, err := runFirst(self("confine", config.Args()))
	if err != nil {
		return fail(ExitCannotRun, err)
	}
	return status
}

// forwarded are the signals a container runtime sends PID 1 that are meant for the
// command. A terminal's own (^C, ^\, a resize) reach the command already, in the
// same foreground group, so they are passed on only without one.
var (
	forwarded = []os.Signal{unix.SIGTERM, unix.SIGHUP, unix.SIGUSR1, unix.SIGUSR2}
	terminals = []os.Signal{unix.SIGINT, unix.SIGQUIT, unix.SIGWINCH}
)

// runFirst starts child and stays until it ends, passing on forwarded signals and
// reaping whatever ends meanwhile, orphans too: it makes itself their subreaper, so
// they come to it even when it isn't PID 1. It returns child's status and how many
// other processes it reaped.
func runFirst(child *exec.Cmd) (status, reaped int, err error) {
	_ = unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, append(append([]os.Signal{unix.SIGCHLD}, forwarded...), terminals...)...)
	defer signal.Stop(signals)
	_, terminalErr := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS)
	atTerminal := terminalErr == nil
	if err := child.Start(); err != nil {
		return 0, 0, err
	}
	for received := range signals {
		if received != unix.SIGCHLD {
			if !atTerminal || !slices.Contains(terminals, received) {
				_ = child.Process.Signal(received)
			}
			continue
		}
		for {
			var wait unix.WaitStatus
			pid, err := unix.Wait4(-1, &wait, unix.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
			if pid != child.Process.Pid {
				reaped++
				continue
			}
			status = wait.ExitStatus()
			if wait.Signaled() {
				status = 128 + int(wait.Signal())
			}
			return status, reaped, nil
		}
	}
	return 0, reaped, nil
}

// Args are config as confine parses them.
func (config Config) Args() []string {
	args := []string{"--cwd", config.Cwd}
	if config.Home != "" {
		args = append(args, "--home", config.Home)
	}
	for _, path := range config.ReadOnly {
		args = append(args, "--ro", path)
	}
	for _, path := range config.ReadWrite {
		args = append(args, "--rw", path)
	}
	for _, entry := range config.Env {
		args = append(args, "--env", entry)
	}
	return append(append(args, "--"), config.Command...)
}

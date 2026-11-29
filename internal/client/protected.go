// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"

	"github.com/atgreen/gr8/internal/sandbox"
)

// protectedPresent are which of the paths the sandbox keeps read-only are in dir.
// Only a path that exists can be kept read-only, so one the command makes is noticed
// at the end of the run instead (podster-si8g).
func protectedPresent(dir string) map[string]bool {
	present := map[string]bool{}
	for _, name := range sandbox.ProtectedInWorkspace {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			present[name] = true
		}
	}
	return present
}

// protectedMade are the protected paths in dir that weren't there before.
func protectedMade(dir string, before map[string]bool) []string {
	var made []string
	for _, name := range sandbox.ProtectedInWorkspace {
		if !before[name] && protectedPresent(dir)[name] {
			made = append(made, name)
		}
	}
	return made
}

// protectedInHome are, by command, the files and directories in $HOME that make it
// run commands later, outside the sandbox: Claude Code's user settings, whose hooks
// run when it next starts, and its plugins, which carry hooks of their own. A profile
// grants their directory read-write for the command's state, so gr8 binds each one
// read-only over that grant (podster-70q1). ~/.claude.json can name MCP servers too,
// but Claude Code rewrites it on every run, so it stays writable.
var protectedInHome = map[string][]string{
	"claude": {".claude/settings.json", ".claude/settings.local.json", ".claude/plugins"},
}

// homeProtected are command's protectedInHome paths, absolute, that lie in one of
// readWrite, the directories the run may write: only there can the sandbox change
// them.
func homeProtected(command, home string, readWrite []string) []string {
	var paths []string
	for _, name := range protectedInHome[filepath.Base(command)] {
		path := filepath.Join(home, name)
		for _, grant := range readWrite {
			if grant = filepath.Clean(grant); path != grant && within(path, grant) {
				paths = append(paths, path)
				break
			}
		}
	}
	return paths
}

// existing are the paths that exist.
func existing(paths []string) map[string]bool {
	present := map[string]bool{}
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			present[path] = true
		}
	}
	return present
}

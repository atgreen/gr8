// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"
	"strings"
)

// WorktreeShared is what a command run in a git worktree at dir needs beyond the
// worktree itself: the repository's shared git directory, where its objects and refs
// live, and the state tools keep beside the main checkout, such as beads' database.
// Neither is under the worktree, so a sandbox granting only the working directory
// left git unable to commit and bd silently starting an empty database there
// (podster-0ii.10). Empty outside a worktree, where the working directory holds both.
func WorktreeShared(dir string) []string {
	for current := dir; ; current = filepath.Dir(current) {
		marker := filepath.Join(current, ".git")
		info, err := os.Stat(marker)
		if err == nil {
			if info.IsDir() {
				return nil // a main checkout: everything it uses is under it
			}
			return worktreeShared(current, marker)
		}
		if parent := filepath.Dir(current); parent == current {
			return nil
		}
	}
}

func worktreeShared(worktree, marker string) []string {
	content, err := os.ReadFile(marker)
	if err != nil {
		return nil
	}
	line := strings.TrimSpace(string(content))
	if !strings.HasPrefix(line, "gitdir:") {
		return nil
	}
	gitdir := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if !filepath.IsAbs(gitdir) {
		gitdir = filepath.Join(worktree, gitdir)
	}
	gitdir = filepath.Clean(gitdir)
	// The sandbox can write .git, so what it names is granted only when it is the
	// repository of this worktree (podster-1gmg.2): a linked worktree's
	// administrative directory, which links back to this .git, under the repository
	// its commondir names; or a submodule's repository, whose core.worktree is here.
	var common string
	if relative, err := os.ReadFile(filepath.Join(gitdir, "commondir")); err == nil {
		common = strings.TrimSpace(string(relative))
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitdir, common)
		}
		common = filepath.Clean(common)
		if !isRepository(common) || filepath.Dir(gitdir) != filepath.Join(common, "worktrees") ||
			linkedPath(gitdir, "gitdir") != filepath.Clean(marker) {
			return nil
		}
	} else {
		common = gitdir
		if !isRepository(common) || coreWorktree(common) != filepath.Clean(worktree) {
			return nil
		}
	}
	// Where it really is: what is granted is checked, and bound, by that.
	common, err = filepath.EvalSymlinks(common)
	if err != nil {
		return nil
	}
	shared := []string{common}
	if filepath.Base(common) == ".git" {
		// A .beads that is a symlink could name anything at all.
		beads := filepath.Join(filepath.Dir(common), ".beads")
		if info, err := os.Lstat(beads); err == nil && info.IsDir() {
			shared = append(shared, beads)
		}
	}
	return shared
}

// isRepository reports whether dir is a git directory: it has HEAD and objects.
func isRepository(dir string) bool {
	info, err := os.Stat(filepath.Join(dir, "HEAD"))
	return err == nil && info.Mode().IsRegular() && isDirectory(filepath.Join(dir, "objects"))
}

// linkedPath is the path the file name in dir holds, relative to dir if it isn't
// absolute; empty when there is none.
func linkedPath(dir, name string) string {
	content, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	path := strings.TrimSpace(string(content))
	if path == "" {
		return ""
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	return filepath.Clean(path)
}

// coreWorktree is the worktree a git directory's config names in core.worktree,
// as a submodule's does; empty when it names none.
func coreWorktree(gitdir string) string {
	content, err := os.ReadFile(filepath.Join(gitdir, "config"))
	if err != nil {
		return ""
	}
	section := ""
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.TrimSpace(strings.Trim(line, "[]")))
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if section == "core" && found && strings.EqualFold(strings.TrimSpace(key), "worktree") {
			path := strings.Trim(strings.TrimSpace(value), `"`)
			if !filepath.IsAbs(path) {
				path = filepath.Join(gitdir, path)
			}
			return filepath.Clean(path)
		}
	}
	return ""
}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// worktreeGrants is what of WorktreeShared(cwd) a run may grant, given the places
// its sandbox can write: nothing when the repository lies in one of them, where the
// sandbox could have forged it and what it links to (podster-5ln6), and never all
// of home (podster-1gmg.2).
func worktreeGrants(cwd, home string, writable []string) []string {
	shared := WorktreeShared(cwd)
	if len(shared) == 0 {
		return nil
	}
	for _, place := range append([]string{cwd}, writable...) {
		if within(shared[0], realPath(place)) {
			return nil
		}
	}
	var grants []string
	for _, path := range shared {
		if !within(realPath(home), path) {
			grants = append(grants, path)
		}
	}
	return grants
}

// realPath is path with its symlinks resolved, or as it is when it can't be.
func realPath(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return filepath.Clean(path)
}

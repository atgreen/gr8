// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestWorktreeSharedNamesTheRepositorysGitAndBeads(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	common := filepath.Join(repo, ".git")
	gitdir := filepath.Join(common, "worktrees", "feature")
	worktree := filepath.Join(root, "repo", "build", "wt-feature")
	for _, dir := range []string{gitdir, filepath.Join(repo, ".beads"), filepath.Join(worktree, "src")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(worktree, ".git"), []byte("gitdir: "+gitdir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitdir, "commondir"), []byte("../..\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// git's back-link: the worktree's .git, from its administrative directory.
	if err := os.WriteFile(filepath.Join(gitdir, "gitdir"), []byte(filepath.Join(worktree, ".git")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"HEAD"} {
		if err := os.WriteFile(filepath.Join(common, file), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(common, "objects"), 0o755); err != nil {
		t.Fatal(err)
	}
	// From the worktree, or anywhere under it.
	for _, dir := range []string{worktree, filepath.Join(worktree, "src")} {
		got := WorktreeShared(dir)
		want := []string{common, filepath.Join(repo, ".beads")}
		if !slices.Equal(got, want) {
			t.Errorf("WorktreeShared(%q) = %q, want %q", dir, got, want)
		}
	}
	// The main checkout needs nothing more than itself.
	if got := WorktreeShared(repo); got != nil {
		t.Errorf("WorktreeShared(main checkout) = %q, want nil", got)
	}
	// A repository without beads shares only its git directory.
	if err := os.RemoveAll(filepath.Join(repo, ".beads")); err != nil {
		t.Fatal(err)
	}
	if got := WorktreeShared(worktree); !slices.Equal(got, []string{common}) {
		t.Errorf("WorktreeShared without .beads = %q", got)
	}
	// Outside any repository: nothing.
	if got := WorktreeShared(t.TempDir()); got != nil {
		t.Errorf("WorktreeShared(outside) = %q, want nil", got)
	}
}

func TestWorktreeSharedGrantsOnlyARealRepositoryThatPointsBack(t *testing.T) {
	// podster-1gmg.2: the sandbox can write a .git file where there was none, or
	// rewrite a worktree's, and the next run would grant what it names.
	root := t.TempDir()
	home := filepath.Join(root, "home")
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	project := filepath.Join(home, "project")
	write(filepath.Join(home, ".bashrc"), "")
	for name, marker := range map[string]string{
		"home":                      "gitdir: " + home,
		"a parent of home":          "gitdir: " + root,
		"relative, up to home":      "gitdir: ..",
		"a git directory, no link":  "gitdir: " + filepath.Join(root, "other", ".git"),
		"commondir names home":      "gitdir: " + filepath.Join(root, "evil", "worktrees", "x"),
		"another worktree's gitdir": "gitdir: " + filepath.Join(root, "repo", ".git", "worktrees", "real"),
	} {
		write(filepath.Join(root, "other", ".git", "HEAD"), "")
		write(filepath.Join(root, "other", ".git", "objects", "x"), "")
		write(filepath.Join(root, "evil", "worktrees", "x", "commondir"), home)
		write(filepath.Join(root, "evil", "worktrees", "x", "gitdir"), filepath.Join(project, ".git"))
		write(filepath.Join(root, "repo", ".git", "HEAD"), "")
		write(filepath.Join(root, "repo", ".git", "objects", "x"), "")
		write(filepath.Join(root, "repo", ".git", "worktrees", "real", "commondir"), "../..")
		write(filepath.Join(root, "repo", ".git", "worktrees", "real", "gitdir"), filepath.Join(root, "wt-real", ".git"))
		write(filepath.Join(project, ".git"), marker+"\n")
		if got := WorktreeShared(project); got != nil {
			t.Errorf("%s: WorktreeShared = %q, want nil", name, got)
		}
	}
	// A submodule's .git names its repository under the superproject's
	// .git/modules, which says where its worktree is.
	super := filepath.Join(root, "super")
	module := filepath.Join(super, ".git", "modules", "lib")
	write(filepath.Join(module, "HEAD"), "")
	write(filepath.Join(module, "objects", "x"), "")
	write(filepath.Join(module, "config"), "[core]\n\tworktree = ../../../lib\n")
	write(filepath.Join(super, "lib", ".git"), "gitdir: ../.git/modules/lib\n")
	if got := WorktreeShared(filepath.Join(super, "lib")); !slices.Equal(got, []string{module}) {
		t.Errorf("submodule: WorktreeShared = %q, want %q", got, module)
	}
	write(filepath.Join(module, "config"), "[core]\n\tworktree = ../../../elsewhere\n")
	if got := WorktreeShared(filepath.Join(super, "lib")); got != nil {
		t.Errorf("a module that names another worktree: WorktreeShared = %q, want nil", got)
	}
}

// podster-5ln6: in a directory with no .git, the sandbox can write a whole
// self-consistent repository and worktree, with a .beads that is a symlink out
// to home; the next run granted what the symlink names.
func TestWorktreeGrantsNothingTheSandboxCouldHaveWritten(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, path string) {
		t.Helper()
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	// forge builds a repository at common, with a linked worktree at worktree.
	forge := func(common, worktree string) {
		admin := filepath.Join(common, "worktrees", "x")
		write(filepath.Join(common, "HEAD"), "")
		write(filepath.Join(common, "objects", "x"), "")
		write(filepath.Join(admin, "commondir"), "../..")
		write(filepath.Join(admin, "gitdir"), filepath.Join(worktree, ".git"))
		write(filepath.Join(worktree, ".git"), "gitdir: "+admin+"\n")
	}
	project := filepath.Join(home, "project")
	claude := filepath.Join(home, ".claude")
	write(filepath.Join(home, ".ssh", "id_ed25519"), "")
	writable := []string{project, claude}

	// The repository inside the working directory, its .beads out to home.
	forge(filepath.Join(project, "fake", ".git"), project)
	link("../..", filepath.Join(project, "fake", ".beads"))
	if got := worktreeGrants(project, home, writable); got != nil {
		t.Errorf("a repository in the working directory: granted %q", got)
	}

	// The repository in another place the sandbox can write, its .beads out to ~/.ssh.
	other := filepath.Join(root, "other")
	forge(filepath.Join(claude, "x", ".git"), other)
	link(filepath.Join(home, ".ssh"), filepath.Join(claude, "x", ".beads"))
	if got := worktreeGrants(other, home, writable); got != nil {
		t.Errorf("a repository the sandbox can write: granted %q", got)
	}

	// A real repository whose .beads is a symlink: its git directory, not the link.
	repo := filepath.Join(root, "repo")
	worktree := filepath.Join(root, "wt")
	forge(filepath.Join(repo, ".git"), worktree)
	link(filepath.Join(home, ".ssh"), filepath.Join(repo, ".beads"))
	if got, want := worktreeGrants(worktree, home, []string{worktree}), []string{filepath.Join(repo, ".git")}; !slices.Equal(got, want) {
		t.Errorf("a symlinked .beads: granted %q, want %q", got, want)
	}

	// A repository reached through a symlinked directory is granted where it really is.
	write(filepath.Join(repo, ".beads2", "x"), "")
	os.Remove(filepath.Join(repo, ".beads"))
	os.Rename(filepath.Join(repo, ".beads2"), filepath.Join(repo, ".beads"))
	link(root, filepath.Join(root, "via"))
	write(filepath.Join(worktree, ".git"), "gitdir: "+filepath.Join(root, "via", "repo", ".git", "worktrees", "x")+"\n")
	write(filepath.Join(repo, ".git", "worktrees", "x", "gitdir"), filepath.Join(worktree, ".git"))
	want := []string{filepath.Join(repo, ".git"), filepath.Join(repo, ".beads")}
	if got := worktreeGrants(worktree, home, []string{worktree}); !slices.Equal(got, want) {
		t.Errorf("through a symlink: granted %q, want %q", got, want)
	}
}

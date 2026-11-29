// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestProtectedPathsPinTheirDirectoriesAndCoverASharedGitDir(t *testing.T) {
	root := t.TempDir()
	for _, directory := range []string{"work/.git/hooks", "work/.claude", "shared/objects", "shared/hooks"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"work/.git/config", "shared/HEAD", "shared/config"} {
		if err := os.WriteFile(filepath.Join(root, file), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := protectedPaths(root, Config{Cwd: "/work", ReadWrite: []string{"/shared", "/missing"}})
	pinned, readOnly := map[string]bool{}, map[string]bool{}
	for _, protection := range got {
		if protection.readOnly {
			readOnly[protection.path] = true
		} else {
			pinned[protection.path] = true
		}
	}
	if !reflect.DeepEqual(pinned, map[string]bool{"/work/.git": true, "/work/.claude": true}) {
		t.Errorf("pinned %v", pinned)
	}
	for _, path := range []string{"/work/.git/hooks", "/work/.git/config", "/work/.envrc", "/work/.mcp.json",
		"/work/.claude/settings.json", "/shared/hooks", "/shared/config"} {
		if !readOnly[path] {
			t.Errorf("%s isn't read-only", path)
		}
	}
	if readOnly["/missing/.git/hooks"] {
		t.Error("a missing grant was protected")
	}
}

func TestProtectedPathsCoverSubmodulesAgentSettingsAndPolicies(t *testing.T) {
	// podster-1gmg.5: a submodule's hooks and config run on the host as the
	// top-level ones do, Claude Code reads hooks from settings.local.json too, and a
	// .gr8 policy can run scripts on the host.
	root := t.TempDir()
	for _, directory := range []string{"work/.git/modules/lib/objects", "work/.git/modules/lib/modules/deep/objects",
		"work/.claude", "work/.gr8", "linked"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"work/.git/modules/lib/HEAD", "work/.git/modules/lib/modules/deep/HEAD", "linked/.git"} {
		if err := os.WriteFile(filepath.Join(root, file), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	readOnly := map[string]bool{}
	for _, config := range []Config{{Cwd: "/work"}, {Cwd: "/linked"}} {
		for _, protection := range protectedPaths(root, config) {
			if protection.readOnly {
				readOnly[protection.path] = true
			}
		}
	}
	for _, path := range []string{"/work/.claude/settings.local.json", "/work/.gr8",
		"/work/.git/modules/lib/hooks", "/work/.git/modules/lib/config",
		"/work/.git/modules/lib/modules/deep/hooks", "/work/.git/modules/lib/modules/deep/config",
		"/linked/.git"} {
		if !readOnly[path] {
			t.Errorf("%s isn't read-only", path)
		}
	}
}

func TestASharedHomeKeepsWhatRunsLaterReadOnly(t *testing.T) {
	// podster-1gmg.6: run from $HOME, the command writes the real home, so what
	// runs code later, or holds gr8's own trust, stays read-only.
	root := t.TempDir()
	readOnly := map[string]bool{}
	for _, protection := range protectedPaths(root, Config{Cwd: "/home/u", Home: "/home/u"}) {
		if protection.readOnly {
			readOnly[protection.path] = true
		}
	}
	for _, path := range []string{"/home/u/.config/gr8", "/home/u/.ssh", "/home/u/.bashrc", "/home/u/.profile"} {
		if !readOnly[path] {
			t.Errorf("%s isn't read-only", path)
		}
	}
	for _, protection := range protectedPaths(root, Config{Cwd: "/home/u/project", Home: "/home/u"}) {
		if protection.path == "/home/u/.ssh" {
			t.Error("a private home protects the real one's files")
		}
	}
}

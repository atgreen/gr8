// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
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

func TestAReadOnlyFileInAWritableHomeGrantIsBoundAfterIt(t *testing.T) {
	// A command's ~/.claude is writable, its settings.json read-only on top: the
	// longer path must be bound after the shorter one to cover it (podster-70q1).
	root := t.TempDir()
	for _, directory := range []string{"work", "home/u/.claude"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "home/u/.claude/settings.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	binds, err := holdBinds(root, Config{Cwd: "/work", Home: "/home/u",
		ReadWrite: []string{"/home/u/.claude"}, ReadOnly: []string{"/home/u/.claude/settings.json"}})
	if err != nil {
		t.Fatal(err)
	}
	order := map[string]int{}
	for i, bind := range binds {
		order[bind.path] = i
		if bind.path == "/home/u/.claude/settings.json" && !bind.readOnly {
			t.Error("settings.json is bound writable")
		}
		if bind.path == "/home/u/.claude" && bind.readOnly {
			t.Error("~/.claude is bound read-only")
		}
		unix.Close(bind.fd)
	}
	settings, ok := order["/home/u/.claude/settings.json"]
	if !ok || settings < order["/home/u/.claude"] {
		t.Errorf("settings.json isn't bound after ~/.claude: %v", order)
	}
}

func TestAProtectedPathUnderAFileIsLeftAlone(t *testing.T) {
	// A project whose .codex is a file has no .codex/rules to protect, just as one
	// without .codex: opening it fails with ENOTDIR rather than ENOENT, which
	// stopped the run. The working directory's own .git is a file in a worktree.
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"work/.codex", "work/.claude", "work/.git"} {
		if err := os.WriteFile(filepath.Join(root, file), nil, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	binds, err := holdBinds(root, Config{Cwd: "/work", Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	bound := map[string]bool{}
	for _, bind := range binds {
		bound[bind.path] = true
		unix.Close(bind.fd)
	}
	if !bound["/work"] || !bound["/work/.git"] {
		t.Errorf("binds %v", bound)
	}
	// The working directory must still exist: a missing one is an error.
	if _, err := holdBinds(root, Config{Cwd: "/work/.codex/sub", Home: "/home/u"}); err == nil {
		t.Error("a working directory under a file was accepted")
	}
}

// podster-q9fk: a submodule's hooks and config were bound read-only, but not the
// directories holding them, so the command could rename .git/modules/lib aside and
// make a new lib with hooks of its own. Every directory from .git/modules down to
// each submodule's repository is pinned, before what is bound read-only in it.
func TestProtectedPathsPinTheDirectoriesHoldingSubmodules(t *testing.T) {
	root := t.TempDir()
	for _, directory := range []string{"work/.git/modules/lib/objects", "work/.git/modules/lib/hooks",
		"work/.git/modules/lib/modules/deep/objects", "work/.git/modules/vendor/x/objects"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"work/.git/modules/lib/HEAD", "work/.git/modules/lib/modules/deep/HEAD",
		"work/.git/modules/vendor/x/HEAD"} {
		if err := os.WriteFile(filepath.Join(root, file), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	at := map[string]int{}
	for i, protection := range protectedPaths(root, Config{Cwd: "/work"}) {
		if !protection.readOnly {
			at[protection.path] = i + 1
		} else {
			at["ro "+protection.path] = i + 1
		}
	}
	for _, path := range []string{"/work/.git/modules", "/work/.git/modules/lib", "/work/.git/modules/lib/modules",
		"/work/.git/modules/lib/modules/deep", "/work/.git/modules/vendor", "/work/.git/modules/vendor/x"} {
		if at[path] == 0 {
			t.Errorf("%s isn't pinned", path)
		}
	}
	if at["/work/.git/modules/lib"] > at["ro /work/.git/modules/lib/hooks"] {
		t.Error("lib's hooks are bound before lib is pinned, and the pin would cover them")
	}
}

func TestProtectedPathsCoverEveryAgentsProjectConfig(t *testing.T) {
	// podster-umv6.1: each coding agent's project configuration that starts MCP
	// servers, hooks, plugins or commands, or widens what it may do, is read-only,
	// and the directories holding it are pinned so it can't be moved aside.
	root := t.TempDir()
	for _, directory := range []string{".gemini", ".cursor", ".factory", ".augment", ".github/copilot", ".amp", ".pi",
		".cline", ".clinerules", ".agents", ".kilo", ".kilocode", ".goose", ".config/goose"} {
		if err := os.MkdirAll(filepath.Join(root, "work", directory), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	readOnly, pinned := map[string]bool{}, map[string]bool{}
	for _, protection := range protectedPaths(root, Config{Cwd: "/work"}) {
		if protection.readOnly {
			readOnly[protection.path] = true
		} else {
			pinned[protection.path] = true
		}
	}
	for _, name := range []string{
		".gemini/settings.json", ".gemini/.env", ".gemini/commands", ".gemini/extensions",
		"opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/plugins", ".opencode/commands",
		"kilo.json", "kilo.jsonc", ".kilo/mcp.json", ".kilo/plugins", ".kilocode", ".kilocodemodes",
		".cursor/mcp.json", ".cursor/cli.json", ".cursor/hooks.json",
		".factory/settings.json", ".factory/settings.local.json", ".factory/hooks.json", ".factory/mcp.json", ".factory/hooks",
		".augment/settings.json", ".augment/settings.local.json", ".augment/commands",
		".github/copilot/settings.json", ".github/copilot/settings.local.json", ".github/hooks", ".github/mcp.json",
		".amp/settings.json", ".amp/plugins",
		".pi/settings.json", ".pi/mcp.json", ".pi/extensions",
		".cline/hooks", ".cline/plugins", ".clinerules/hooks",
		".agents/plugins", ".goose/recipes", ".config/goose/settings.json",
		".aider.conf.yml",
	} {
		if !readOnly[filepath.Join("/work", name)] {
			t.Errorf("%s isn't read-only", name)
		}
	}
	for _, name := range []string{".gemini", ".cursor", ".factory", ".augment", ".github", ".github/copilot", ".amp", ".pi",
		".cline", ".clinerules", ".agents", ".goose", ".config", ".config/goose", ".kilo"} {
		if !pinned[filepath.Join("/work", name)] {
			t.Errorf("%s isn't pinned", name)
		}
	}
	// A directory that isn't there isn't pinned.
	if pinned["/work/.opencode"] {
		t.Error("a missing directory was pinned")
	}
}

func TestASharedHomeKeepsEveryAgentsConfigReadOnly(t *testing.T) {
	// Run from $HOME, a command writes the real home, so each agent's configuration
	// that runs code later is protected there, whichever command runs (podster-umv6.1).
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "home/u"), 0o755); err != nil {
		t.Fatal(err)
	}
	readOnly := map[string]bool{}
	for _, protection := range protectedPaths(root, Config{Cwd: "/home/u", Home: "/home/u"}) {
		if protection.readOnly {
			readOnly[protection.path] = true
		}
	}
	for command, names := range AgentHomeConfig {
		for _, name := range names {
			if !strings.Contains(name, "*") && !readOnly[filepath.Join("/home/u", name)] {
				t.Errorf("%s's %s isn't read-only in a shared home", command, name)
			}
		}
	}
}

func TestTwoLoginsInOneFileShareOneStandIn(t *testing.T) {
	// podster-umv6.3: OpenCode keeps its ChatGPT and Copilot logins in one auth.json.
	// Each login's stand-in copy was made from the real file and bound over it in
	// turn, so the last one showed the other login's real token.
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "h"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "h/auth.json"),
		[]byte(`{"openai":{"access":"real-o"},"github-copilot":{"access":"real-c"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	files := readPlaceholders(root, []string{"/h/auth.json#openai/access", "/h/auth.json#github-copilot/access"})
	if len(files) != 1 || !reflect.DeepEqual(files[0].keys, []string{"openai/access", "github-copilot/access"}) {
		t.Fatalf("placeholders %+v", files)
	}
	standIn, err := StandInFile(files[0].path, files[0].real, files[0].keys)
	if err != nil || strings.Contains(string(standIn), "real-") {
		t.Errorf("stand-in %s %v", standIn, err)
	}
	// A whole-file stand-in for the same path stands in for every token there.
	if files := readPlaceholders(root, []string{"/h/auth.json#openai/access", "/h/auth.json"}); len(files) != 1 || files[0].keys != nil {
		t.Errorf("with a whole-file placeholder %+v", files)
	}
}

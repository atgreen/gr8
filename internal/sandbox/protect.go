// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"slices"
	"strings"
)

// ProtectedInWorkspace are the paths in a writable directory that run code later on
// the host, outside any sandbox, so the command may read but not change them: git's
// hooks and config (core.hooksPath, filters and fsmonitor all name programs),
// husky's hooks, editors' tasks and settings, direnv's .envrc, and the agent
// configuration that starts MCP servers and hooks. Claude Code's sandbox and Codex
// protect the same. gr8's own .gr8 policies can run scripts on the host too
// (podster-1gmg.5).
var ProtectedInWorkspace = append([]string{
	".git/hooks", ".git/config", ".husky", ".vscode", ".idea", ".envrc",
	".mcp.json", ".claude/settings.json", ".claude/settings.local.json",
	".codex/config.toml", ".codex/hooks.json", ".codex/rules", ".gr8",
	// The other coding agents' project configuration (podster-umv6.1).
	".gemini/settings.json", ".gemini/.env", ".gemini/commands", ".gemini/extensions", ".gemini/policies",
	"opencode.json", "opencode.jsonc", "kilo.json", "kilo.jsonc", ".kilo/mcp.json", ".kilocode", ".kilocodemodes",
	".cursor/mcp.json", ".cursor/cli.json", ".cursor/hooks.json", ".cursor/sandbox.json", ".cursor/commands", ".cursor/plugins",
	".factory/settings.json", ".factory/settings.local.json", ".factory/hooks.json", ".factory/mcp.json", ".factory/hooks",
	".factory/commands", ".factory/droids", ".factory/automations", ".factory/worktree-setups",
	".augment/settings.json", ".augment/settings.local.json", ".augment/commands", ".augment/plugins", ".augment/extensions",
	".augment/daemon-config.json", ".augment/daemon-config.local.json",
	".github/copilot/settings.json", ".github/copilot/settings.local.json", ".github/hooks", ".github/mcp.json", ".github/lsp.json",
	".amp/settings.json", ".amp/plugins",
	".pi/settings.json", ".pi/mcp.json", ".pi/extensions",
	".cline/hooks", ".cline/plugins", ".clinerules/hooks",
	".agents/plugins", ".goose/recipes", ".config/goose/settings.json",
	// Aider runs its lint-cmd and test-cmd from the project's own configuration.
	".aider.conf.yml",
}, openCodeConfig(".opencode", ".kilo")...)

// protectedInSharedHome are the paths in a real home, shared because the command
// runs from it or above it, that run code later or hold gr8's trust: gr8's
// policies and approvals, ssh's keys and config, gpg's, and the shells' startup
// files (podster-1gmg.6).
var protectedInSharedHome = append([]string{
	".config/gr8", ".ssh", ".gnupg", ".bashrc", ".bash_profile", ".bash_login",
	".profile", ".zshrc", ".zshenv", ".zprofile", ".config/fish",
	".config/systemd/user", ".config/autostart",
}, agentHomeConfigPaths()...)

// agentHomeConfigPaths are the paths of AgentHomeConfig that ProtectedInWorkspace
// doesn't already cover in a home (podster-70q1): an agent's configuration is
// protected in a shared home whichever command runs. A name with a * stands for files
// that may not exist yet, and is left to the command's own run.
func agentHomeConfigPaths() []string {
	var paths []string
	for _, names := range AgentHomeConfig {
		for _, name := range names {
			if !strings.Contains(name, "*") && !slices.Contains(ProtectedInWorkspace, name) && !slices.Contains(paths, name) {
				paths = append(paths, name)
			}
		}
	}
	slices.Sort(paths)
	return paths
}

// pinnedInWorkspace are the directories holding protected paths, bound onto
// themselves so they become mount points: a mount point can't be renamed or
// removed, so the command can't move .git aside and write a copy without the
// protection.
var pinnedInWorkspace = []string{".git", ".claude", ".codex", ".gemini", ".cursor", ".factory", ".augment",
	".github", ".github/copilot", ".amp", ".pi", ".cline", ".clinerules", ".agents", ".goose", ".config", ".config/goose", ".opencode", ".kilo"}

// AgentHomeConfig are, by command, the files and directories in $HOME that make it
// run commands later, outside the sandbox: Claude Code's user settings, whose hooks
// run when it next starts, and its plugins, which carry hooks of their own. A profile
// grants their directory read-write for the command's state, so gr8 binds each one
// read-only over that grant (podster-70q1). ~/.claude.json can name MCP servers too,
// but Claude Code rewrites it on every run, so it stays writable, and save-back
// leaves out the sandbox's changes to those keys (podster-3hqo).
var AgentHomeConfig = map[string][]string{
	"claude": {".claude/settings.json", ".claude/settings.local.json", ".claude/plugins"},
	// Codex's config and its profiles name notify, MCP servers, hooks and auth
	// commands; hooks.json and .env are read at start and rules decide what it runs
	// unasked; and packages holds the standalone installer's codex, the one ~/.local/bin
	// links to.
	"codex": {".codex/config.toml", ".codex/*.config.toml", ".codex/hooks.json", ".codex/.env",
		".codex/rules", ".codex/packages"},
	// The other agents' (podster-umv6.1): what names MCP servers, hooks, plugins,
	// extensions and commands that run programs, what widens what an agent may do
	// unasked, and the .env files they load.
	"opencode": openCodeConfig(".config/opencode", ".opencode"),
	"kilo":     kiloConfig,
	"kilocode": kiloConfig,
	"amp":      {".config/amp/settings.json", ".config/amp/plugins", ".config/amp/tools"},
	"copilot": {".copilot/settings.json", ".copilot/mcp-config*", ".copilot/lsp-config*", ".copilot/permissions-config*",
		".copilot/hooks", ".copilot/extensions", ".copilot/installed-plugins"},
	// Folder trust decides whether a project's own settings and hooks load.
	"gemini": {".gemini/settings.json", ".gemini/.env", ".gemini/extensions", ".gemini/commands", ".gemini/policies",
		".gemini/trustedFolders.json"},
	// Aider loads the key the OpenRouter sign-in saved as a .env file, which can
	// set any of its options.
	"aider":        {".aider/oauth-keys.env"},
	"goose":        {".config/goose/config.yaml", ".config/goose/permission.yaml", ".config/goose/settings.json", ".config/goose/recipes"},
	"auggie":       {".augment/settings.json", ".augment/commands", ".augment/plugins", ".augment/extensions"},
	"pi":           {".pi/agent/settings.json", ".pi/agent/mcp.json", ".pi/agent/extensions", ".pi/agent/tools", ".pi/agent/trust.json"},
	"cursor-agent": cursorConfig,
	"agent":        cursorConfig,
	"cline":        {".cline/hooks", ".cline/plugins", ".cline/data/settings/cline_mcp_settings.json"},
	"droid": {".factory/settings.json", ".factory/settings.local.json", ".factory/hooks.json", ".factory/mcp.json",
		".factory/hooks", ".factory/commands", ".factory/droids", ".factory/automations", ".factory/worktree-setups"},
}

// openCodeConfig are what OpenCode, and Kilo after it, read from each of its
// configuration directories: its configuration files, and the plugins (TypeScript it
// runs), commands and agents beside them.
func openCodeConfig(directories ...string) []string {
	var paths []string
	for _, directory := range directories {
		for _, name := range []string{"config.json", "opencode.json", "opencode.jsonc", "plugin", "plugins",
			"command", "commands", "agent", "agents"} {
			paths = append(paths, directory+"/"+name)
		}
	}
	return paths
}

var kiloConfig = append(openCodeConfig(".config/kilo", ".kilo"), ".config/kilo/kilo.json", ".config/kilo/kilo.jsonc",
	".kilo/kilo.json", ".kilo/kilo.jsonc", ".kilo/mcp.json")

var cursorConfig = []string{".cursor/cli-config.json", ".cursor/mcp.json", ".cursor/sandbox.json", ".cursor/hooks.json",
	".cursor/commands", ".cursor/plugins"}

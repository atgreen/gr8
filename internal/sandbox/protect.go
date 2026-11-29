// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

// ProtectedInWorkspace are the paths in a writable directory that run code later on
// the host, outside any sandbox, so the command may read but not change them: git's
// hooks and config (core.hooksPath, filters and fsmonitor all name programs),
// husky's hooks, editors' tasks and settings, direnv's .envrc, and the agent
// configuration that starts MCP servers and hooks. Claude Code's sandbox and Codex
// protect the same. gr8's own .gr8 policies can run scripts on the host too
// (podster-1gmg.5).
var ProtectedInWorkspace = []string{
	".git/hooks", ".git/config", ".husky", ".vscode", ".idea", ".envrc",
	".mcp.json", ".claude/settings.json", ".claude/settings.local.json",
	".codex/config.toml", ".codex/hooks.json", ".codex/rules", ".gr8",
}

// protectedInSharedHome are the paths in a real home, shared because the command
// runs from it or above it, that run code later or hold gr8's trust: gr8's
// policies and approvals, ssh's keys and config, gpg's, and the shells' startup
// files (podster-1gmg.6).
var protectedInSharedHome = []string{
	".config/gr8", ".ssh", ".gnupg", ".bashrc", ".bash_profile", ".bash_login",
	".profile", ".zshrc", ".zshenv", ".zprofile", ".config/fish",
	".config/systemd/user", ".config/autostart",
	// The agents' own, beyond what ProtectedInWorkspace covers there (podster-70q1).
	".claude/plugins", ".codex/.env", ".codex/packages",
}

// pinnedInWorkspace are the directories holding protected paths, bound onto
// themselves so they become mount points: a mount point can't be renamed or
// removed, so the command can't move .git aside and write a copy without the
// protection.
var pinnedInWorkspace = []string{".git", ".claude", ".codex"}

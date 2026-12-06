package client

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// podster-umv6.1: the coding agents beyond Claude Code and Codex get their state,
// and what in it runs code later stays read-only.

func TestEachAgentGetsItsOwnState(t *testing.T) {
	home := "/home/u"
	for command, want := range map[string][]string{
		"opencode":     {".local/share/opencode", ".config/opencode", ".cache/opencode", ".local/state/opencode", ".opencode"},
		"kilo":         {".local/share/kilo", ".local/share/kilo-uts", ".config/kilo", ".cache/kilo", ".kilo"},
		"kilocode":     {".local/share/kilo"},
		"amp":          {".config/amp", ".local/share/amp", ".cache/amp", ".amp"},
		"copilot":      {".copilot", ".cache/copilot"},
		"gemini":       {".gemini"},
		"aider":        {".aider"},
		"goose":        {".config/goose", ".local/share/goose", ".local/state/goose"},
		"auggie":       {".augment"},
		"pi":           {".pi"},
		"cursor-agent": {".cursor", ".config/cursor", ".local/share/cursor-agent"},
		"agent":        {".cursor", ".config/cursor"},
		"cline":        {".cline"},
		"droid":        {".factory"},
	} {
		grant := Profile("/usr/local/bin/"+command, home, nil)
		for _, name := range want {
			path := filepath.Join(home, name)
			if !slices.Contains(grant.ReadWrite, path) || !slices.Contains(grant.Directories, path) {
				t.Errorf("%s isn't given %s: %v", command, path, grant.ReadWrite)
			}
		}
		// Every agent reads the skills coding agents share.
		if !slices.Contains(grant.ReadOnly, filepath.Join(home, ".agents")) {
			t.Errorf("%s doesn't read ~/.agents", command)
		}
		// None is given another agent's state, or a credentials file it doesn't own.
		for _, path := range grant.ReadWrite {
			if path == filepath.Join(home, ".claude") || path == filepath.Join(home, ".codex") || path == filepath.Join(home, ".env") {
				t.Errorf("%s is given %s", command, path)
			}
		}
	}
	// Aider reads its home configuration but can't change it.
	grant := Profile("aider", home, nil)
	if !slices.Contains(grant.ReadOnly, filepath.Join(home, ".aider.conf.yml")) || slices.Contains(grant.ReadWrite, filepath.Join(home, ".aider.conf.yml")) {
		t.Errorf("aider: %+v", grant)
	}
}

func TestEachAgentsConfigThatRunsCodeStaysReadOnly(t *testing.T) {
	home := "/home/u"
	for command, want := range map[string][]string{
		"opencode":     {".config/opencode/opencode.json", ".config/opencode/plugin", ".config/opencode/command", ".opencode/plugins"},
		"kilo":         {".config/kilo/kilo.json", ".config/kilo/plugins", ".kilo/mcp.json"},
		"amp":          {".config/amp/settings.json", ".config/amp/plugins"},
		"copilot":      {".copilot/settings.json", ".copilot/hooks", ".copilot/extensions"},
		"gemini":       {".gemini/settings.json", ".gemini/.env", ".gemini/extensions", ".gemini/commands", ".gemini/trustedFolders.json"},
		"aider":        {".aider/oauth-keys.env"},
		"goose":        {".config/goose/config.yaml", ".config/goose/permission.yaml"},
		"auggie":       {".augment/settings.json", ".augment/commands"},
		"pi":           {".pi/agent/settings.json", ".pi/agent/mcp.json", ".pi/agent/extensions"},
		"cursor-agent": {".cursor/mcp.json", ".cursor/cli-config.json", ".cursor/hooks.json"},
		"cline":        {".cline/hooks", ".cline/plugins", ".cline/data/settings/cline_mcp_settings.json"},
		"droid":        {".factory/settings.json", ".factory/hooks.json", ".factory/mcp.json", ".factory/hooks"},
	} {
		grant := Profile(command, home, nil)
		got := homeProtected(command, home, grant.ReadWrite)
		for _, name := range want {
			if !slices.Contains(got, filepath.Join(home, name)) {
				t.Errorf("%s: %s isn't kept read-only: %v", command, name, got)
			}
		}
	}
	// Cursor's agent is also installed as agent; its protection follows the name.
	if !reflect.DeepEqual(protectedInHome["agent"], protectedInHome["cursor-agent"]) ||
		!reflect.DeepEqual(protectedInHome["kilocode"], protectedInHome["kilo"]) {
		t.Error("an agent's other command name isn't protected alike")
	}
}

func TestAgentsAreToldTheirContextWhereTheyCanBe(t *testing.T) {
	context := agentContext("")
	for _, tc := range []struct{ command, want []string }{
		{[]string{"pi"}, []string{"pi", "--append-system-prompt", context}},
		{[]string{"pi", "-p", "hi"}, []string{"pi", "--append-system-prompt", context, "-p", "hi"}},
		{[]string{"auggie", "--print", "hi"}, []string{"auggie", "--append-system-prompt", context, "--print", "hi"}},
		{[]string{"droid"}, []string{"droid", "--append-system-prompt", context}},
		// droid exec has options of its own, the flag among them.
		{[]string{"droid", "exec", "hi"}, []string{"droid", "exec", "--append-system-prompt", context, "hi"}},
		// Another of droid's commands isn't given it.
		{[]string{"droid", "mcp", "list"}, []string{"droid", "mcp", "list"}},
		// goose appends --system in a session or a run, and goose alone starts a session.
		{[]string{"goose"}, []string{"goose", "session", "--system", context}},
		{[]string{"goose", "session"}, []string{"goose", "session", "--system", context}},
		{[]string{"goose", "run", "-t", "hi"}, []string{"goose", "run", "--system", context, "-t", "hi"}},
		{[]string{"goose", "configure"}, []string{"goose", "configure"}},
		// --system can't go with a recipe.
		{[]string{"goose", "run", "--recipe", "r.yaml"}, []string{"goose", "run", "--recipe", "r.yaml"}},
	} {
		if got := withContext(tc.command, context); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: got %q", tc.command, got)
		}
	}
	// The user's own appended prompt wins.
	for _, own := range [][]string{
		{"pi", "--append-system-prompt", "mine"},
		{"auggie", "--append-system-prompt=mine"},
		{"droid", "exec", "--append-system-prompt-file", "f", "hi"},
		{"goose", "run", "--system", "mine"},
	} {
		if got := withContext(own, context); !reflect.DeepEqual(got, own) {
			t.Errorf("%q was given gr8's context: %q", own, got)
		}
	}
}

func TestTheAgentContextNamesNoOneAgent(t *testing.T) {
	// The context is told to every agent, so its list of what's read-only can't be
	// Claude's and Codex's alone.
	text := agentContext("")
	if !strings.Contains(text, "MCP servers") || !strings.Contains(text, "hooks") {
		t.Errorf("the context doesn't say agents' config is read-only: %q", text)
	}
}

func TestProtectedInHomeNamesExistingHomeGrants(t *testing.T) {
	// Each protected path lies in its command's writable state, or protecting it
	// does nothing.
	home := t.TempDir()
	for command, names := range protectedInHome {
		grant := Profile(command, home, nil)
		for _, name := range names {
			path := filepath.Join(home, strings.ReplaceAll(name, "*", "x"))
			inside := false
			for _, writable := range grant.ReadWrite {
				if within(path, writable) && path != writable {
					inside = true
				}
			}
			if !inside {
				t.Errorf("%s: %s isn't in its writable state %v", command, name, grant.ReadWrite)
			}
		}
	}
}

// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// sandboxContext is what an agent is told about the sandbox it runs in. An agent that
// doesn't know a refused host is policy retries it, hunts for a mirror or blames the
// network; told, it says what was refused and how the user allows it. nono's claude
// pack teaches the same with a skill and hooks (podster-dz4q).
const sandboxContext = `You are running inside gr8, a sandbox on the user's own machine. Its limits are enforced outside you; nothing you run can change them.

- Network: only the hostnames the user's policy allows resolve and connect. Any other host fails, typically as "could not resolve host". gr8 asks the user at their terminal whether to allow it. Don't retry, try mirrors, or look for another way round: tell the user which host was refused, and that they can answer gr8's prompt or start again with gr8 --allow HOST.%s
- Files: you can write the working directory and the paths the user granted; the rest is read-only, and your home directory is private and temporary apart from those grants. Git's hooks and .git/config, .husky, .vscode, .idea, .envrc, .mcp.json, .claude/settings.json, .claude/settings.local.json, .codex's config, hooks and rules, and .gr8 are read-only by design, as are the same in your own ~/.claude and ~/.codex, because they run code on the user's machine later: say so rather than trying chmod or copies. For the same reason git remote add and git push -u fail.
- Credentials: tokens you can see may be stand-ins that gr8's proxy replaces with the real ones for the right host. Don't print, copy or send them elsewhere. Some credentials you never see: a client certificate the proxy presents for you, and an SSH key with which it logs in to a host the user named, so ssh and git over SSH to that host work with no key here. Such an SSH connection runs commands, as git does, but not an interactive shell; its host key is certified by gr8, so don't turn off ssh's host key checking. If git signs your commits here, it does so through gr8's agent with a key you never see; if signing fails, tell the user rather than committing unsigned (--no-gpg-sign) or changing git's signing settings.
- A server you start can't be reached from the user's browser unless gr8 was started with --publish PORT; if they need it, tell them so.`

// clusterContext tells an agent about the run's own namespace (podster-1prn), and to
// run any container it needs there.
const clusterContext = `
- Containers and Kubernetes: this run has its own namespace, %[1]s, on the user's gr8s cluster, deleted when the run ends. Whenever you need a container (a database or other service to test against, a tool that ships only as an image), run it there with kubectl: kubectl run, kubectl create, or a Pod, Deployment, Job or Service manifest. KUBECONFIG is already set and its namespace is this one, so leave out -n and don't write namespace: default into manifests. Reach a Service from here as SERVICE.%[1]s.svc.cluster.local. Pods there have the same network limits you do, must run as non-root (Pod Security restricted), and share this run's CPU and memory. You can't see or change anything else on the cluster.`

// noClusterContext tells an agent with no namespace that it has nowhere to run a
// container.
const noClusterContext = `
- Containers: this run has no Kubernetes namespace to run a container in. If a task needs one, tell the user.`

// agentContext is sandboxContext, saying where containers run: in the run's namespace
// when it has one, nowhere when it hasn't.
func agentContext(namespace string) string {
	if namespace == "" {
		return fmt.Sprintf(sandboxContext, noClusterContext)
	}
	return fmt.Sprintf(sandboxContext, fmt.Sprintf(clusterContext, namespace))
}

// agentContextFlag is how a known agent is handed sandboxContext: the arguments
// that carry it, and whether the user's own arguments set it already.
type agentContextFlag struct {
	flags func(context string) []string
	set   func(arguments []string) bool
}

// agentContextFlags are, by the command's name, how gr8 tells an agent its context.
var agentContextFlags = map[string]agentContextFlag{
	"claude": {
		flags: func(context string) []string { return []string{"--append-system-prompt", context} },
		set: func(arguments []string) bool {
			return slices.ContainsFunc(arguments, func(argument string) bool {
				return argument == "--append-system-prompt" || strings.HasPrefix(argument, "--append-system-prompt=")
			})
		},
	},
	// Codex appends developer_instructions to its own prompt as a developer message;
	// -c takes a TOML value.
	"codex": {
		flags: func(context string) []string { return []string{"-c", "developer_instructions=" + tomlString(context)} },
		set: func(arguments []string) bool {
			for i, argument := range arguments {
				value, ok := strings.CutPrefix(argument, "--config=")
				if !ok {
					value, ok = strings.CutPrefix(argument, "-c=")
				}
				if !ok && (argument == "-c" || argument == "--config") && i+1 < len(arguments) {
					value, ok = arguments[i+1], true
				}
				if ok && strings.HasPrefix(strings.TrimSpace(value), "developer_instructions") {
					return true
				}
			}
			return false
		},
	},
}

// tomlString is text as a TOML basic string.
func tomlString(text string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range text {
		switch {
		case r == '"' || r == '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\t':
			out.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&out, `\u%04X`, r)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
	return out.String()
}

// WithAgentContext returns command with the agent told it's sandboxed, and about the
// run's namespace when it has one, when gr8 knows how to tell it and the user hasn't
// set that themselves.
func WithAgentContext(command []string, namespace string) []string {
	return withContext(command, agentContext(namespace))
}

// withContext returns command with the agent told context, when gr8 knows how to
// tell it and the user hasn't set that themselves.
func withContext(command []string, context string) []string {
	if len(command) == 0 {
		return command
	}
	agent, ok := agentContextFlags[filepath.Base(command[0])]
	if !ok || agent.set(command[1:]) {
		return command
	}
	extra := agent.flags(context)
	return append(append([]string{command[0]}, extra...), command[1:]...)
}

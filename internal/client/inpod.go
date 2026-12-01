// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/atgreen/gr8/internal/sandbox"
)

// inPodContext is what an agent under gr8 --in-pod is told: a run in a Pod gr8 didn't
// make, such as a multigr8 session's, fenced by gr8s from its Gr8Run. The user isn't
// at a terminal of gr8's here: whatever started the Pod asks them.
const inPodContext = `You are running inside gr8, a sandbox, in a Pod on the user's gr8s cluster. Its limits are enforced outside you; nothing you run can change them.
- Network: only the hostnames the user's policy allows resolve and connect. Any other host fails, typically as "could not resolve host", and the user may be asked whether to allow it. Don't retry, try mirrors, or look for another way round: tell the user which host was refused.
- Files: you can write the working directory, your home directory and the paths the user granted; the rest is read-only.
- Credentials: tokens you can see may be stand-ins that gr8s's proxy replaces with the real ones for the right host. Don't print, copy or send them elsewhere. Some credentials you never see: a client certificate the proxy presents for you, and an SSH key with which it logs in to a host the user named, so ssh and git over SSH to that host work with no key here. If git signs your commits here, it does so through gr8s's agent with a key you never see; if signing fails, tell the user rather than committing unsigned (--no-gpg-sign) or changing git's signing settings.`

// AgentContextEnv carries inPodContext to whatever runs under gr8 --in-pod, for a
// wrapper (multigr8-session) to hand to the agent it starts.
const AgentContextEnv = "GR8_AGENT_CONTEXT"

// inPodPolicy is what gr8 --in-pod reads of a policy file: the part of gr8's policy
// (or a Gr8Run's spec.policy) that is the sandbox's, not gr8s's.
type inPodPolicy struct {
	Home struct {
		ReadWrite []string `json:"readWrite"`
		ReadOnly  []string `json:"readOnly"`
	} `json:"home"`
	Env  map[string]string `json:"env"`
	Hide []string          `json:"hide"`
}

// InPodConfig is the sandbox gr8 --in-pod gives its command (multigr8-1uy.5), from its
// arguments and environ, the container's environment: --cwd DIR (the working
// directory by default), --rw PATH, --ro PATH, --policy FILE, then -- and the
// command. A policy's home paths are relative to $HOME. The command keeps environ,
// with the policy's env and AgentContextEnv added.
func InPodConfig(args, environ []string) (sandbox.Config, error) {
	var config sandbox.Config
	var policyFile string
	var readWrite, readOnly []string // the flags', after the policy's
	for len(args) > 0 {
		flag := args[0]
		args = args[1:]
		if flag == "--" {
			config.Command = args
			break
		}
		if len(args) == 0 {
			return sandbox.Config{}, fmt.Errorf("--in-pod: %s needs a value", flag)
		}
		value := args[0]
		args = args[1:]
		switch flag {
		case "--cwd":
			config.Cwd = value
		case "--rw":
			readWrite = append(readWrite, value)
		case "--ro":
			readOnly = append(readOnly, value)
		case "--policy":
			policyFile = value
		default:
			return sandbox.Config{}, fmt.Errorf("--in-pod: unknown flag %s", flag)
		}
	}
	if len(config.Command) == 0 {
		return sandbox.Config{}, fmt.Errorf("--in-pod: no command; usage: gr8 --in-pod [--cwd DIR] [--rw PATH] [--ro PATH] [--policy FILE] -- COMMAND [ARG...]")
	}
	if config.Cwd == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return sandbox.Config{}, err
		}
		config.Cwd = cwd
	}
	if !filepath.IsAbs(config.Cwd) {
		return sandbox.Config{}, fmt.Errorf("--in-pod: --cwd must be absolute, not %q", config.Cwd)
	}
	for _, entry := range environ {
		if home, ok := strings.CutPrefix(entry, "HOME="); ok {
			config.Home = home
		}
	}
	env := slices.DeleteFunc(slices.Clone(environ), func(entry string) bool {
		return strings.HasPrefix(entry, AgentContextEnv+"=")
	})
	if policyFile != "" {
		raw, err := os.ReadFile(policyFile)
		if err != nil {
			return sandbox.Config{}, fmt.Errorf("--in-pod: %w", err)
		}
		var policy inPodPolicy
		if err := json.Unmarshal(raw, &policy); err != nil {
			return sandbox.Config{}, fmt.Errorf("--in-pod: %s: %w", policyFile, err)
		}
		if len(policy.Hide) > 0 {
			return sandbox.Config{}, fmt.Errorf("--in-pod: %s: hide needs the view a laptop run builds; a Pod can't hide files yet", policyFile)
		}
		for _, grant := range []struct {
			paths []string
			into  *[]string
		}{{policy.Home.ReadWrite, &config.ReadWrite}, {policy.Home.ReadOnly, &config.ReadOnly}} {
			for _, path := range grant.paths {
				if config.Home == "" || filepath.IsAbs(path) || slices.Contains(strings.Split(path, "/"), "..") {
					return sandbox.Config{}, fmt.Errorf("--in-pod: %s: %q is not a path in $HOME", policyFile, path)
				}
				*grant.into = append(*grant.into, filepath.Join(config.Home, path))
			}
		}
		for _, name := range slices.Sorted(maps.Keys(policy.Env)) {
			env = append(env, name+"="+policy.Env[name])
		}
	}
	config.ReadWrite = append(config.ReadWrite, readWrite...)
	config.ReadOnly = append(config.ReadOnly, readOnly...)
	config.Env = append(env, AgentContextEnv+"="+inPodContext)
	config.Command = withContext(config.Command, inPodContext)
	return config, nil
}

// InPod runs gr8 --in-pod: the command as the container's first process, confined.
func InPod(args []string) int {
	config, err := InPodConfig(args, os.Environ())
	if err != nil {
		fmt.Fprintf(os.Stderr, "gr8: %v\n", err)
		return sandbox.ExitCannotRun
	}
	return sandbox.InPod(config)
}

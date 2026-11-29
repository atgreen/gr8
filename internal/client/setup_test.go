// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// APICall is one kind of request gr8 makes; namespaced ones go to the user's own
// namespace.
type APICall struct {
	Group      string `json:"group"`
	Resource   string `json:"resource"`
	Verb       string `json:"verb"`
	Namespaced bool   `json:"namespaced"`
}

// gr8Calls is every API call gr8 makes. The gr8s suite checks gr8s-server's grant to
// a gr8 user against it (tests/fixtures/gr8-api-calls.json), so a call added here
// without a grant there fails CI rather than on a desktop.
var gr8Calls = func() []APICall {
	var calls []APICall
	add := func(group, resource string, namespaced bool, verbs ...string) {
		for _, verb := range verbs {
			calls = append(calls, APICall{group, resource, verb, namespaced})
		}
	}
	add("", "pods", true, "create", "get", "delete", "patch")
	add("", "pods/exec", true, "create", "get")
	// --publish: the sandbox's dev server on this host's loopback.
	add("", "pods/portforward", true, "create", "get")
	add("", "secrets", true, "create", "get", "update", "patch", "delete")
	add("agents.kruise.io", "securityprofiles", true, "create", "get", "update", "patch", "delete")
	// What the node refused the run, told at its end.
	add("gr8s.io", "flows", true, "list", "watch")
	add("", "nodes", false, "get", "list")
	add("", "namespaces", false, "get")
	add("gr8.gr8s.io", "sandboxprofiles", false, "create", "get", "list", "update", "delete")
	add("policy.networking.k8s.io", "clusternetworkpolicies", false, "create", "delete")
	return calls
}()

var gr8CallsFixture = filepath.Join("..", "..", "testdata", "gr8-api-calls.json")

func TestTheAPICallsFixtureIsGr8s(t *testing.T) {
	raw, err := json.MarshalIndent(gr8Calls, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if os.Getenv("GR8_UPDATE_FIXTURES") == "1" {
		if err := os.WriteFile(gr8CallsFixture, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fixture, err := os.ReadFile(gr8CallsFixture)
	if err != nil {
		t.Fatalf("%v (GR8_UPDATE_FIXTURES=1 go test ./... writes it)", err)
	}
	if !bytes.Equal(fixture, raw) {
		t.Errorf("%s is not gr8's calls any more; rerun with GR8_UPDATE_FIXTURES=1 and copy it to gr8s's tests/fixtures", gr8CallsFixture)
	}
}

func TestDefaultKubeconfigPrefersWhatSetupWrote(t *testing.T) {
	home := t.TempDir()
	env := map[string]string{}
	getenv := func(name string) string { return env[name] }
	if !NeedsSetup("", getenv, home) {
		t.Error("an empty home needs setup")
	}
	if got := DefaultKubeconfig("", getenv, home); got != "" {
		t.Errorf("with nothing set up, DefaultKubeconfig = %q, want client-go's default", got)
	}
	if err := os.MkdirAll(filepath.Join(home, ".kube"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kube", "config"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if NeedsSetup("", getenv, home) {
		t.Error("an existing ~/.kube/config needs no setup")
	}
	path := SetupKubeconfig(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DefaultKubeconfig("", getenv, home); got != path {
		t.Errorf("DefaultKubeconfig = %q, want gr8's own %q before ~/.kube/config", got, path)
	}
	if got := DefaultKubeconfig("/named", getenv, home); got != "/named" {
		t.Errorf("--kubeconfig lost to %q", got)
	}
	env["KUBECONFIG"] = "/env"
	if got := DefaultKubeconfig("", getenv, home); got != path {
		t.Errorf("DefaultKubeconfig = %q, want gr8's own %q before $KUBECONFIG, which stays kubectl's", got, path)
	}
	if got := DefaultKubeconfig("", getenv, t.TempDir()); got != "" {
		t.Errorf("without gr8's own, DefaultKubeconfig = %q, want client-go's $KUBECONFIG", got)
	}
	if NeedsSetup("", getenv, t.TempDir()) {
		t.Error("$KUBECONFIG needs no setup")
	}
	env["GR8_KUBECONFIG"] = "/gr8"
	if got := DefaultKubeconfig("", getenv, home); got != "/gr8" {
		t.Errorf("$GR8_KUBECONFIG lost to %q", got)
	}
	if got := DefaultKubeconfig("/named", getenv, home); got != "/named" {
		t.Errorf("--kubeconfig lost to %q", got)
	}
	delete(env, "KUBECONFIG")
	if NeedsSetup("", getenv, t.TempDir()) {
		t.Error("$GR8_KUBECONFIG needs no setup")
	}
}

const issuedKubeconfig = `apiVersion: v1
kind: Config
clusters:
  - name: gr8s
    cluster:
      server: https://127.0.0.1:6443
contexts:
  - name: gr8s
    context:
      cluster: gr8s
      namespace: NAMESPACE
      user: gr8s
current-context: gr8s
users:
  - name: gr8s
    user:
      token: t
`

func TestGr8FollowsTheNamespaceItsKubeconfigNames(t *testing.T) {
	directory := t.TempDir()
	for namespace, want := range map[string]string{"gr8-alice": "gr8-alice", "gr8": "gr8", "default": "gr8"} {
		path := filepath.Join(directory, namespace)
		if err := os.WriteFile(path, []byte(strings.Replace(issuedKubeconfig, "NAMESPACE", namespace, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := DefaultNamespace(path); got != want {
			t.Errorf("a kubeconfig naming %s: DefaultNamespace = %q, want %q", namespace, got, want)
		}
	}
}

func TestSetupAsksTheServerAndPassesOnWhyNot(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "gr8.sock")
	if ServerRunning(socket) {
		t.Fatal("nothing listens yet")
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	replies := []string{`{"kubeconfig":"apiVersion: v1\n"}`, `{"error":"alice is not in group gr8"}`}
	go func() {
		for _, reply := range replies {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = connection.Write([]byte(reply))
			connection.Close()
		}
	}()
	if kubeconfig, err := AskForKubeconfig(socket); err != nil || string(kubeconfig) != "apiVersion: v1\n" {
		t.Errorf("AskForKubeconfig = %q, %v", kubeconfig, err)
	}
	if _, err := AskForKubeconfig(socket); err == nil || !strings.Contains(err.Error(), "not in group gr8") {
		t.Errorf("a refusal came back as %v", err)
	}
}

func TestStartServerOnlyOnAMachineThatIsNoNodeYet(t *testing.T) {
	machine := func(server, agentActive, agentEnabled string, apiPort bool) Machine {
		return Machine{
			Unit: func(name string) (string, string) {
				if name == "gr8s-agent.service" {
					return agentActive, agentEnabled
				}
				return server, "disabled"
			},
			Listening: func(string) bool { return apiPort },
		}
	}
	for _, c := range []struct {
		name    string
		machine Machine
		start   bool
		refuses string
	}{
		{"a fresh install", machine("inactive", "inactive", "disabled", false), true, ""},
		{"a server that failed before", machine("failed", "inactive", "disabled", false), true, ""},
		{"a server starting", machine("activating", "inactive", "disabled", true), false, ""},
		{"a server running", machine("active", "inactive", "disabled", true), false, ""},
		{"an agent of another cluster", machine("inactive", "active", "enabled", false), false, "gr8s-agent"},
		{"an agent enabled but stopped", machine("inactive", "inactive", "enabled", false), false, "gr8s-agent"},
		{"another Kubernetes on 6443", machine("inactive", "inactive", "disabled", true), false, "6443"},
	} {
		start, err := c.machine.StartServer()
		if start != c.start || (c.refuses == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.refuses)) {
			t.Errorf("%s: start %v, error %v", c.name, start, err)
		}
	}
}

func TestAFailedStartSaysWhyFromTheServicesJournals(t *testing.T) {
	// podster-ytg3: on a fresh VM gr8 said only "exit status 1"; the reasons were in
	// the journals. These are the two from the v0.1.0 walkthrough, as journalctl -o cat
	// prints them.
	journals := map[string][]string{
		"gr8s-kms": {
			"Starting gr8s-kms.service - gr8s KMS v2 plugin: the key that protects gr8s Secrets at rest...",
			"gr8s-kms.service: Failed to set up special execution directory in /var/lib: Permission denied",
			"gr8s-kms.service: Failed at step STATE_DIRECTORY spawning /usr/bin/systemd-creds: Permission denied",
			"gr8s-kms.service: Control process exited, code=exited, status=238/STATE_DIRECTORY",
			"gr8s-kms.service: Failed with result 'exit-code'.",
			"Failed to start gr8s-kms.service - gr8s KMS v2 plugin: the key that protects gr8s Secrets at rest.",
		},
		"gr8s-server": {
			"   gr8s v1.37.2-gr8s.10 · a self-contained, Kubernetes-compatible cluster",
			"gr8s: this host routes through 169.254.1.1, so the node gateway is 169.254.2.1 (set --node-gateway on every node of this cluster the same way)",
			"gr8s: Pod pool 10.80.0.0/12 overlaps host route 10.80.32.11/32 in table 255 (interface enp1s0); 'gr8s doctor --fix' removes stale gr8s-owned interfaces",
			"gr8s-server.service: Main process exited, code=exited, status=2/INVALIDARGUMENT",
			"Failed to start gr8s-server.service - gr8s Kubernetes server.",
		},
	}
	why := startFailure(func(unit string) []string { return journals[unit] })
	for _, want := range []string{
		"gr8s-kms.service: Failed to set up special execution directory in /var/lib: Permission denied",
		"gr8s: Pod pool 10.80.0.0/12 overlaps host route 10.80.32.11/32",
		"journalctl -u gr8s-server -u gr8s-kms",
	} {
		if !strings.Contains(why, want) {
			t.Errorf("the explanation lacks %q:\n%s", want, why)
		}
	}
	for _, noise := range []string{"Failed with result", "Failed to start gr8s", "node gateway", "self-contained"} {
		if strings.Contains(why, noise) {
			t.Errorf("the explanation repeats %q:\n%s", noise, why)
		}
	}
	// Nothing to go on: it still says where to look.
	if why := startFailure(func(string) []string { return nil }); !strings.Contains(why, "journalctl -u gr8s-server") {
		t.Errorf("empty journals: %q", why)
	}
}

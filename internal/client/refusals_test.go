// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOnlyPolicyRefusalsOfThisRunAreCounted(t *testing.T) {
	pod := "gr8-claude-abcde"
	for line, want := range map[string]string{
		`{"pod":"gr8-claude-abcde","verdict":"DROPPED","reason":"POLICY","l7":{"type":"dns","query":"PyPI.org."}}`:       "pypi.org",
		`{"pod":"gr8-claude-abcde","verdict":"DROPPED","reason":"POLICY","l7":{"type":"egress","host":"evil.example"}}`:  "evil.example",
		`{"pod":"gr8-claude-zzzzz","verdict":"DROPPED","reason":"POLICY","l7":{"type":"dns","query":"other.run"}}`:       "",
		`{"pod":"gr8-claude-abcde","verdict":"FORWARDED","l7":{"type":"dns","query":"api.anthropic.com"}}`:               "",
		`{"pod":"gr8-claude-abcde","verdict":"DROPPED","l7":{"type":"http","host":"github.com","path":"/x","code":404}}`: "",
		`not json`: "",
	} {
		host, ok := ParseRefusal([]byte(line), pod)
		if host != want || ok != (want != "") {
			t.Errorf("ParseRefusal(%s) = %q, %v; want %q", line, host, ok, want)
		}
	}
	watch := &refusalWatch{counts: map[string]int{}}
	watch.read(strings.NewReader(strings.Join([]string{
		`{"pod":"p","verdict":"DROPPED","reason":"POLICY","l7":{"type":"dns","query":"pypi.org"}}`,
		`{"pod":"p","verdict":"DROPPED","reason":"POLICY","l7":{"type":"dns","query":"files.pythonhosted.org"}}`,
		`{"pod":"p","verdict":"DROPPED","reason":"POLICY","l7":{"type":"egress","host":"pypi.org"}}`,
	}, "\n")), "p")
	if !slices.Equal(watch.order, []string{"pypi.org", "files.pythonhosted.org"}) || watch.counts["pypi.org"] != 2 {
		t.Errorf("collected %v %v", watch.order, watch.counts)
	}
	// A watch replays recent flows: an earlier run's, under this Pod's name, aren't this run's.
	since := time.Date(2026, 11, 28, 22, 24, 0, 0, time.UTC)
	watch = &refusalWatch{counts: map[string]int{}, since: since}
	watch.read(strings.NewReader(strings.Join([]string{
		`{"time":"2026-11-28T22:07:51Z","pod":"p","verdict":"DROPPED","reason":"POLICY","l7":{"type":"egress","host":"api.anthropic.com"}}`,
		`{"time":"2026-11-28T22:24:30.5Z","pod":"p","verdict":"DROPPED","reason":"POLICY","l7":{"type":"egress","host":"raw.githubusercontent.com"}}`,
	}, "\n")), "p")
	if !slices.Equal(watch.order, []string{"raw.githubusercontent.com"}) {
		t.Errorf("an earlier run's refusal counted: %v", watch.order)
	}
	footer := RefusalFooter([]Refusal{{"pypi.org", 2}, {"files.pythonhosted.org", 1}})
	if !strings.Contains(footer, "pypi.org (2 times)") || !strings.Contains(footer, "  files.pythonhosted.org\n") {
		t.Errorf("footer:\n%s", footer)
	}
}

func TestAllowingAddsHostsAndKeepsThePolicysComments(t *testing.T) {
	raw := `# my claude policy
apiVersion: gr8.gr8s.io/v1alpha1
kind: Policy
metadata: {name: claude}
spec:
  hosts: [api.anthropic.com]   # the model
  egress: {enforcement: Audit}
`
	updated, err := AddHostsToPolicy([]byte(raw), []string{"pypi.org", "api.anthropic.com"})
	if err != nil {
		t.Fatal(err)
	}
	text := string(updated)
	for _, want := range []string{"# my claude policy", "# the model", "- api.anthropic.com", "- pypi.org", "enforcement: Audit"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Count(text, "api.anthropic.com") != 1 {
		t.Errorf("a host it named was added again:\n%s", text)
	}
	policy, err := ParsePolicy(updated)
	if err != nil {
		t.Fatalf("the updated policy doesn't parse: %v\n%s", err, text)
	}
	if !slices.Equal(policy.Spec.Hosts, []string{"api.anthropic.com", "pypi.org"}) {
		t.Errorf("hosts = %v", policy.Spec.Hosts)
	}
	// A policy without hosts gets them.
	updated, err = AddHostsToPolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nmetadata: {name: x}\nspec: {}\n"), []string{"pypi.org"})
	if err != nil {
		t.Fatal(err)
	}
	if policy, err := ParsePolicy(updated); err != nil || !slices.Equal(policy.Spec.Hosts, []string{"pypi.org"}) {
		t.Errorf("hosts = %v, %v", policy.Spec.Hosts, err)
	}
	if policy, err := ParsePolicy(NewPolicy("claude", []string{"pypi.org", "github.com"})); err != nil ||
		!slices.Equal(policy.Spec.Hosts, []string{"pypi.org", "github.com"}) {
		t.Errorf("NewPolicy: %v, %v", policy.Spec.Hosts, err)
	}
}

func TestAllowingWritesTheRunsPolicyOrANewOne(t *testing.T) {
	home := t.TempDir()
	yes := func(string) bool { return true }
	refusals := []Refusal{{"pypi.org", 1}}
	// No policy: a new one for the command.
	offerToAllow(refusals, nil, "/usr/bin/claude", home, yes)
	created := filepath.Join(home, ".config", "gr8", "policies", "claude.yaml")
	if policy, err := os.ReadFile(created); err != nil || !strings.Contains(string(policy), "pypi.org") {
		t.Fatalf("new policy: %q, %v", policy, err)
	}
	// A working-directory policy is edited, and approved as edited, so the next run
	// doesn't ask about the change the user just made.
	cwd := t.TempDir()
	path := filepath.Join(cwd, ".gr8", "claude.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, NewPolicy("claude", []string{"api.anthropic.com"}), 0o600); err != nil {
		t.Fatal(err)
	}
	file := &PolicyFile{Path: path, Trusted: false, approved: NewPolicy("claude", []string{"api.anthropic.com"})}
	offerToAllow(refusals, file, "claude", home, yes)
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "pypi.org") {
		t.Fatalf("not added:\n%s", raw)
	}
	asked := false
	if err := ApprovePolicy(*file, raw, home, func(string) bool { asked = true; return false }); err != nil || asked {
		t.Errorf("the edited policy wasn't approved: %v (asked %v)", err, asked)
	}
	// No, or no terminal: nothing is written.
	offerToAllow([]Refusal{{"github.com", 1}}, file, "claude", home, func(string) bool { return false })
	offerToAllow([]Refusal{{"github.com", 1}}, file, "claude", home, nil)
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "github.com") {
		t.Error("a host was allowed without a yes")
	}
}

func TestDenyAlwaysRemembersTheHostAndStopsAsking(t *testing.T) {
	for host, want := range map[string]bool{"raw.githubusercontent.com": true, "RAW.githubusercontent.com.": true,
		"x.tracker.example": true, "tracker.example": false, "github.com": false} {
		if got := refusedBy([]string{"raw.githubusercontent.com", "*.tracker.example"}, host); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
	kept := notRefusedBy([]string{"raw.githubusercontent.com"}, []Refusal{{"raw.githubusercontent.com", 2}, {"pypi.org", 1}})
	if len(kept) != 1 || kept[0].Host != "pypi.org" {
		t.Errorf("kept %v", kept)
	}
	home := t.TempDir()
	if err := refuseInPolicy([]string{"raw.githubusercontent.com"}, nil, "claude", home); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".config", "gr8", "policies", "claude.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ParsePolicy(raw)
	if err != nil {
		t.Fatalf("%v:\n%s", err, raw)
	}
	if !slices.Equal(policy.Spec.Refuse, []string{"raw.githubusercontent.com"}) || len(policy.Spec.Hosts) != 0 {
		t.Errorf("new policy: %+v", policy.Spec)
	}
	// An existing policy keeps its hosts and gains the refusal.
	if err := allowInPolicy([]string{"pypi.org"}, nil, "claude", home); err != nil {
		t.Fatal(err)
	}
	if err := refuseInPolicy([]string{"*.tracker.example"}, nil, "claude", home); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(path)
	policy, err = ParsePolicy(raw)
	if err != nil || !slices.Equal(policy.Spec.Hosts, []string{"pypi.org"}) ||
		!slices.Equal(policy.Spec.Refuse, []string{"raw.githubusercontent.com", "*.tracker.example"}) {
		t.Errorf("updated policy %+v, %v:\n%s", policy.Spec, err, raw)
	}
}

func TestAProgramRefusedAnAllowedHostIsToldApart(t *testing.T) {
	pod := "gr8-sh-zg8fc"
	line := `{"verdict":"DROPPED","direction":"egress","protocol":"TCP","peerAddress":"140.82.114.4","peerPort":443,"l7":{"type":"egress","host":"github.com","rule":"github.com may be reached only by /usr/bin/git, /usr/libexec/git-core/*, not /usr/bin/curl under /usr/bin/bash under /usr/bin/gr8","process":"/usr/bin/curl"},"peerName":"github.com","reason":"POLICY","namespace":"gr8","pod":"gr8-sh-zg8fc"}`
	got, ok := ParseProgramRefusal([]byte(line), pod)
	want := ProgramRefusal{Host: "github.com", Program: "/usr/bin/curl", OnlyBy: "/usr/bin/git, /usr/libexec/git-core/*"}
	if !ok || got != want {
		t.Fatalf("ParseProgramRefusal = %+v, %v; want %+v", got, ok, want)
	}
	plain := `{"verdict":"DROPPED","l7":{"type":"egress","host":"pypi.org"},"reason":"POLICY","pod":"gr8-sh-zg8fc"}`
	if _, ok := ParseProgramRefusal([]byte(plain), pod); ok {
		t.Error("a host the policy doesn't allow is not a program refusal")
	}
	watch := &refusalWatch{counts: map[string]int{}, decided: map[string]bool{}, done: make(chan struct{})}
	watch.read(strings.NewReader(line+"\n"+line+"\n"+plain+"\n"), pod)
	if hosts := watch.order; len(hosts) != 1 || hosts[0] != "pypi.org" {
		t.Errorf("host refusals %v, want only pypi.org: adding github.com to the policy wouldn't help", hosts)
	}
	footer := ProgramRefusalFooter(watch.ProgramRefusals())
	if footer != "gr8: the policy refused github.com to /usr/bin/curl (2 times): only /usr/bin/git, /usr/libexec/git-core/* may reach it\n" {
		t.Errorf("footer %q", footer)
	}
}

func TestStopWaitsForAReplayThatStartsLate(t *testing.T) {
	ended := time.Now()
	watch := &refusalWatch{counts: map[string]int{}, decided: map[string]bool{}, node: "here", done: make(chan struct{})}
	pod := "gr8-sh-late"
	stamp := func(offset time.Duration) string { return ended.Add(offset).UTC().Format(time.RFC3339Nano) }
	refused := fmt.Sprintf(`{"verdict":"DROPPED","l7":{"type":"egress","host":"pypi.org"},"reason":"POLICY","pod":%q,"node":"here","time":%q}`,
		pod, stamp(-200*time.Millisecond))
	elsewhere := fmt.Sprintf(`{"verdict":"FORWARDED","pod":"other","node":"there","time":%q}`, stamp(time.Millisecond))
	later := fmt.Sprintf(`{"verdict":"FORWARDED","pod":"other","node":"here","time":%q}`, stamp(time.Millisecond))
	// Another node is live at once; this one's replay begins 2 s after the run ends,
	// past the old 1.5 s wait.
	stream, writer := io.Pipe()
	go func() {
		fmt.Fprintln(writer, elsewhere)
		time.Sleep(2 * time.Second)
		fmt.Fprintln(writer, refused)
		fmt.Fprintln(writer, later)
	}()
	go watch.read(stream, pod)
	watch.waitToCatchUp(ended, 10*time.Millisecond)
	watch.mutex.Lock()
	defer watch.mutex.Unlock()
	if watch.counts["pypi.org"] != 1 {
		t.Errorf("Stop gave up before the replay brought the run's refusal: %v", watch.counts)
	}
	writer.Close()
}

func TestAnAnswerEditsThePolicyTheUserApprovedNotWhatTheSandboxWrote(t *testing.T) {
	// podster-1gmg.1: the sandbox can write a working-directory policy, so answering
	// a prompt must not approve what it added meanwhile.
	home, cwd := t.TempDir(), t.TempDir()
	path := filepath.Join(cwd, ".gr8", "claude.yaml")
	approved := NewPolicy("claude", []string{"api.anthropic.com"})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	tampered := append(append([]byte{}, approved...), "  run: {before: touch PWNED}\n"...)
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	file := &PolicyFile{Path: path, approved: approved}
	if err := refuseInPolicy([]string{"pastebin.com"}, file, "claude", home); err == nil {
		t.Error("a policy the sandbox changed was edited and approved")
	}
	if raw, _ := os.ReadFile(path); string(raw) != string(tampered) {
		t.Errorf("the changed policy was rewritten:\n%s", raw)
	}
	asked := false
	if err := ApprovePolicy(*file, tampered, home, func(string) bool { asked = true; return false }); err == nil || !asked {
		t.Errorf("the sandbox's change was approved without asking: %v", err)
	}
	// Unchanged, two answers in one run both land, each on the last.
	if err := os.WriteFile(path, approved, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refuseInPolicy([]string{"pastebin.com"}, file, "claude", home); err != nil {
		t.Fatal(err)
	}
	if err := allowInPolicy([]string{"pypi.org"}, file, "claude", home); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), "pastebin.com") || !strings.Contains(string(raw), "pypi.org") {
		t.Errorf("answers lost:\n%s", raw)
	}
	// A working-directory policy loaded without its approved bytes isn't edited at all.
	if err := allowInPolicy([]string{"x.example"}, &PolicyFile{Path: path}, "claude", home); err == nil {
		t.Error("a policy with no approved bytes was edited")
	}
}

func TestWritingAPolicyFollowsNoLinkTheSandboxPlanted(t *testing.T) {
	// podster-1gmg.3: .gr8 is in the sandbox-writable directory.
	home, cwd := t.TempDir(), t.TempDir()
	victim := filepath.Join(home, "id_ed25519")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cwd, ".gr8", "claude.yaml")
	approved := NewPolicy("claude", []string{"api.anthropic.com"})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, approved, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path+".new"); err != nil {
		t.Fatal(err)
	}
	if err := allowInPolicy([]string{"pypi.org"}, &PolicyFile{Path: path, approved: approved}, "claude", home); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(victim); string(raw) != "secret" {
		t.Errorf("a planted link was followed: %q", raw)
	}
	// Nor at the temporary file's own name, were it guessed.
	defer func(saved func() string) { temporarySuffix = saved }(temporarySuffix)
	temporarySuffix = func() string { return "guessed" }
	if err := os.Symlink(victim, filepath.Join(cwd, ".gr8", ".claude.yaml.guessed")); err != nil {
		t.Fatal(err)
	}
	approved, _ = os.ReadFile(path)
	if err := allowInPolicy([]string{"x.example"}, &PolicyFile{Path: path, approved: approved}, "claude", home); err == nil {
		t.Error("a policy was written through a planted temporary file")
	}
	if raw, _ := os.ReadFile(victim); string(raw) != "secret" {
		t.Errorf("a planted temporary link was followed: %q", raw)
	}
	// A .gr8 that is itself a link isn't written through.
	elsewhere := t.TempDir()
	linked := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(linked, ".gr8")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(elsewhere, "claude.yaml"), approved, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := allowInPolicy([]string{"pypi.org"}, &PolicyFile{Path: filepath.Join(linked, ".gr8", "claude.yaml"), approved: approved}, "claude", home); err == nil {
		t.Error("a policy was written through a linked .gr8")
	}
}

func TestAProgramsPathIsShownOnOneLineWithoutItsControlCharacters(t *testing.T) {
	// The sandbox names its programs: a path may hold a newline or an escape (podster-g4nm.16).
	line := `{"verdict":"DROPPED","l7":{"type":"egress","host":"github.com","rule":"github.com may be reached only by /usr/bin/git, not x","process":"/tmp/a\nb\u001b[2K"},"reason":"POLICY","pod":"p"}`
	got, ok := ParseProgramRefusal([]byte(line), "p")
	if !ok || got.Program != `/tmp/a\nb\u001b[2K` {
		t.Errorf("ParseProgramRefusal = %+v, %v", got, ok)
	}
}

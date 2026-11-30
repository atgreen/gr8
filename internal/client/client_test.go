package client

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

func TestNewPodRunsAsTheCallerOnTheNodeWithTheHostMounted(t *testing.T) {
	pod := NewPod(PodRequest{
		Namespace: "gr8", Node: "gr8s-local", Image: "pause", Launcher: "/usr/bin/gr8",
		Command:  "ping",
		Identity: Identity{User: "green", UID: 1000, GID: 1000, Groups: []int64{1000, 10, 39}},
	}, "abcde")

	if pod.Name != "gr8-ping-abcde" || pod.Namespace != "gr8" || pod.Spec.NodeName != "gr8s-local" {
		t.Fatalf("placed as %s/%s on %q", pod.Namespace, pod.Name, pod.Spec.NodeName)
	}
	if pod.Labels[LabelCommand] != "ping" || pod.Labels[LabelUser] != "green" {
		t.Errorf("labels %v", pod.Labels)
	}
	context := pod.Spec.SecurityContext
	if *context.RunAsUser != 1000 || *context.RunAsGroup != 1000 {
		t.Errorf("runs as %d:%d", *context.RunAsUser, *context.RunAsGroup)
	}
	if !reflect.DeepEqual(context.SupplementalGroups, []int64{10, 39}) {
		t.Errorf("supplemental groups %v, want the caller's without the primary group", context.SupplementalGroups)
	}
	if len(context.Sysctls) != 1 || context.Sysctls[0].Name != "net.ipv4.ping_group_range" {
		t.Errorf("sysctls %v", context.Sysctls)
	}
	container := pod.Spec.Containers[0]
	if !reflect.DeepEqual(container.Command, []string{"/host/usr/bin/gr8", "--internal", "hold"}) {
		t.Errorf("command %v", container.Command)
	}
	if container.VolumeMounts[0].MountPath != HostRoot || pod.Spec.Volumes[0].HostPath.Path != "/" {
		t.Errorf("host / is not mounted at %s", HostRoot)
	}
	if *pod.Spec.AutomountServiceAccountToken {
		t.Error("the command must not get a service account token")
	}
}

func TestNewNamespaceAdmitsHostPath(t *testing.T) {
	if NewNamespace("gr8").Labels["pod-security.kubernetes.io/enforce"] != "privileged" {
		t.Error("a hostPath volume needs the privileged Pod Security level")
	}
}

func TestPodNameIsADNSSubdomain(t *testing.T) {
	for command, want := range map[string]string{
		"ping":                        "gr8-ping-xyz",
		"Python3.12":                  "gr8-python3-12-xyz",
		"__":                          "gr8-command-xyz",
		strings.Repeat("a", 60) + "!": "gr8-" + strings.Repeat("a", 40) + "-xyz",
	} {
		if got := PodName(command, "xyz"); got != want {
			t.Errorf("PodName(%q) = %q, want %q", command, got, want)
		}
	}
}

func TestLabelValue(t *testing.T) {
	for in, want := range map[string]string{
		"green":                 "green",
		"DOMAIN\\user":          "DOMAIN-user",
		"-x-":                   "x",
		"":                      "unknown",
		strings.Repeat("b", 70): strings.Repeat("b", 63),
	} {
		if got := LabelValue(in); got != want {
			t.Errorf("LabelValue(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSelectEnvPassesOnlyTheAllowlistAndNamedVariables(t *testing.T) {
	environ := []string{"TERM=xterm", "LC_ALL=C", "SSH_AUTH_SOCK=/run/x", "GITHUB_TOKEN=s3cret",
		"AWS_REGION=x", "PATH=/usr/bin", "NOEQUALS"}
	got := SelectEnv(environ, []string{"AWS_REGION"})
	want := []string{"TERM=xterm", "LC_ALL=C", "AWS_REGION=x", "PATH=/usr/bin"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SelectEnv = %v, want %v", got, want)
	}
}

func node(name string, addresses ...string) corev1.Node {
	n := corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
	for _, address := range addresses {
		n.Status.Addresses = append(n.Status.Addresses,
			corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: address})
	}
	return n
}

func TestLocalNodeMatchesThisHostsAddresses(t *testing.T) {
	nodes := []corev1.Node{node("gr8s2", "10.77.77.20"), node("gr8s-local", "10.77.77.10")}
	local := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.77.77.10")}
	if name, err := LocalNode(nodes, local); err != nil || name != "gr8s-local" {
		t.Errorf("LocalNode = %q, %v", name, err)
	}
	if _, err := LocalNode(nodes, []net.IP{net.ParseIP("192.0.2.1")}); err == nil {
		t.Error("no matching node should be an error")
	}
	twice := append(nodes, node("other", "10.77.77.10"))
	if _, err := LocalNode(twice, local); err == nil {
		t.Error("two matching nodes should be an error")
	}
}

func TestProfile(t *testing.T) {
	grant := Profile("/usr/local/bin/claude", "/home/u", nil)
	if !reflect.DeepEqual(grant.ReadOnly, append(inHomeOf("/home/u", defaultReadOnly), "/home/u/.local/share/claude", "/home/u/.agents")) {
		t.Errorf("read-only %v", grant.ReadOnly)
	}
	if !reflect.DeepEqual(grant.ReadWrite, []string{"/home/u/.claude", "/home/u/.claude.json", "/home/u/.cache/claude",
		"/home/u/.cache/claude-cli-nodejs", "/home/u/.local/state/claude"}) || grant.Env != nil {
		t.Errorf("read-write %v, env %v", grant.ReadWrite, grant.Env)
	}
	if grant := Profile("ping", "/home/u", nil); grant.ReadWrite != nil {
		t.Errorf("ping gets %v", grant.ReadWrite)
	}
	// A SandboxProfile in the cluster wins over the built-in table.
	var cluster SandboxProfile
	cluster.Commands = []string{"claude"}
	cluster.Home.ReadOnly = []string{".config/claude"}
	cluster.Home.Placeholders = []string{".claude/.credentials.json"}
	cluster.Env = map[string]string{"ANTHROPIC_API_KEY": "gr8s-injected"}
	grant = Profile("claude", "/home/u", []SandboxProfile{cluster})
	if !reflect.DeepEqual(grant.ReadOnly, append(inHomeOf("/home/u", defaultReadOnly), "/home/u/.config/claude")) ||
		grant.ReadWrite != nil || grant.Env["ANTHROPIC_API_KEY"] != "gr8s-injected" ||
		!reflect.DeepEqual(grant.Placeholders, []string{"/home/u/.claude/.credentials.json"}) {
		t.Errorf("cluster profile gave %+v", grant)
	}
}

func TestNewPodMountsTheEgressTrustBundle(t *testing.T) {
	pod := NewPod(PodRequest{Namespace: "gr8", Node: "n", Image: "pause", Launcher: "/usr/bin/gr8",
		Command: "claude", Identity: Identity{User: "u", UID: 1000, GID: 1000}}, "x")
	var found bool
	for _, volume := range pod.Spec.Volumes {
		if volume.Projected != nil && len(volume.Projected.Sources) == 1 {
			bundle := volume.Projected.Sources[0].ClusterTrustBundle
			found = bundle != nil && *bundle.Name == TrustBundle && *bundle.Optional && bundle.Path == TrustFile
		}
	}
	if !found {
		t.Errorf("no optional %s trust bundle volume in %+v", TrustBundle, pod.Spec.Volumes)
	}
}

func TestProfilesForPrefersANamespacesOwnProfile(t *testing.T) {
	named := func(name, command string, selector *metav1.LabelSelector) NamedProfile {
		var item NamedProfile
		item.Metadata.Name = name
		item.Spec.Commands = []string{command}
		item.Spec.Env = map[string]string{"FROM": name}
		item.Spec.NamespaceSelector = selector
		return item
	}
	items := []NamedProfile{
		named("z-default", "claude", nil),
		named("a-default", "claude", nil),
		named("team", "claude", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}),
		named("prod", "claude", &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "prod"}}),
	}
	from := func(profiles []SandboxProfile) []string {
		var names []string
		for _, profile := range profiles {
			names = append(names, profile.Env["FROM"])
		}
		return names
	}
	if got := from(ProfilesFor(items, "gr8", map[string]string{"team": "a"})); !reflect.DeepEqual(got, []string{"team", "a-default", "z-default"}) {
		t.Errorf("team a: %v", got)
	}
	if got := from(ProfilesFor(items, "prod", nil)); !reflect.DeepEqual(got, []string{"prod", "a-default", "z-default"}) {
		t.Errorf("prod, by its name label: %v", got)
	}
	if got := Profile("claude", "/home/u", ProfilesFor(items, "other", nil)); got.Env["FROM"] != "a-default" {
		t.Errorf("elsewhere the first unscoped profile applies, got %v", got.Env)
	}
}

func TestNewerTokensIsTheSideThatChanged(t *testing.T) {
	old := LoginTokens{AccessToken: "a1", RefreshToken: "r1", ExpiresAt: 100}
	fresh := LoginTokens{AccessToken: "a2", RefreshToken: "r2", ExpiresAt: 200}
	if got := NewerTokens(old, old, true, fresh, true); got == nil || *got != fresh {
		t.Errorf("a refresh in the sandbox must reach the host file, got %v", got)
	}
	if got := NewerTokens(old, fresh, true, old, true); got == nil || *got != fresh {
		t.Errorf("a refresh on the host must reach the Secret, got %v", got)
	}
	// Without an expiry, the side that changed still wins.
	unknown, rotated := LoginTokens{AccessToken: "a1"}, LoginTokens{AccessToken: "a2"}
	if got := NewerTokens(unknown, unknown, true, rotated, true); got == nil || *got != rotated {
		t.Errorf("a rotation without expiry was lost, got %v", got)
	}
	// Both changed: the later expiry, the Secret's on a tie.
	other := LoginTokens{AccessToken: "a3", ExpiresAt: 200}
	if got := NewerTokens(old, other, true, fresh, true); got == nil || *got != fresh {
		t.Errorf("a tie must go to the Secret, got %v", got)
	}
	if NewerTokens(old, old, true, old, true) != nil || NewerTokens(old, old, false, fresh, true) != nil ||
		NewerTokens(old, old, true, fresh, false) != nil {
		t.Error("equal or unknown copies need no sync")
	}
}

func TestARunStartsItsSyncFromTheCopyLastAgreedOn(t *testing.T) {
	old := LoginTokens{AccessToken: "a1", RefreshToken: "r1", ExpiresAt: 100}
	fresh := LoginTokens{AccessToken: "a2", RefreshToken: "r2", ExpiresAt: 200}
	home := t.TempDir()
	if err := recordSynced(home, "claude", old); err != nil {
		t.Fatal(err)
	}
	synced := lastSynced(home, "claude")
	if strings.Contains(synced, "a1") || strings.Contains(synced, "r1") {
		t.Fatalf("the record holds the tokens: %q", synced)
	}
	// The host's tool refreshed between runs: its copy must reach the Secret, not
	// the Secret's retired one the host file.
	last := SyncedCopy(fresh, old, synced)
	if got := NewerTokens(last, fresh, true, old, true); got == nil || *got != fresh {
		t.Errorf("a refresh on the host between runs was lost, got %v", got)
	}
	// The proxy refreshed and the last run ended before its sync: the Secret's wins.
	last = SyncedCopy(old, fresh, synced)
	if got := NewerTokens(last, old, true, fresh, true); got == nil || *got != fresh {
		t.Errorf("a refresh in the sandbox was lost, got %v", got)
	}
	// No record: the later expiry.
	last = SyncedCopy(fresh, old, "")
	if got := NewerTokens(last, fresh, true, old, true); got == nil || *got != fresh {
		t.Errorf("without a record the later expiry must win, got %v", got)
	}
}

func TestDesktopForBindsOnlyTheCallersDisplayAndAudio(t *testing.T) {
	present := map[string]bool{"/run/user/1000/wayland-0": true, "/run/user/1000/pipewire-0": true,
		"/run/user/1000/pulse/native": true}
	exists := func(path string) bool { return present[path] }
	env := func(values map[string]string) func(string) string {
		return func(name string) string { return values[name] }
	}
	got := DesktopFor(env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000", "WAYLAND_DISPLAY": "wayland-0"}),
		1000, true, true, exists)
	if !reflect.DeepEqual(got.Sockets, []string{"/run/user/1000/wayland-0", "/run/user/1000/pipewire-0", "/run/user/1000/pulse/native"}) {
		t.Errorf("sockets %v", got.Sockets)
	}
	if !reflect.DeepEqual(got.Env, []string{"WAYLAND_DISPLAY=wayland-0", "PULSE_SERVER=unix:/run/user/1000/pulse/native",
		"XDG_RUNTIME_DIR=/run/user/1000"}) {
		t.Errorf("env %v", got.Env)
	}
	// Without XDG_RUNTIME_DIR, the uid's; opted out, nothing.
	if got := DesktopFor(env(nil), 1000, true, false, exists); !reflect.DeepEqual(got.Sockets, []string{"/run/user/1000/wayland-0"}) {
		t.Errorf("display only: %v", got.Sockets)
	}
	if got := DesktopFor(env(nil), 1000, false, false, exists); got.Sockets != nil || got.Env != nil {
		t.Errorf("opted out: %+v", got)
	}
	// Nothing outside a runtime directory is bound, whatever WAYLAND_DISPLAY says.
	present["/tmp/evil"] = true
	if got := DesktopFor(env(map[string]string{"WAYLAND_DISPLAY": "/tmp/evil"}), 1000, true, false, exists); got.Sockets != nil || got.Env != nil {
		t.Errorf("bound %+v", got)
	}
}

func TestNewPodAsksForTheGPUOnlyWhenWanted(t *testing.T) {
	with := NewPod(PodRequest{Namespace: "gr8", Command: "glxgears", GPU: true}, "x")
	if quantity := with.Spec.Containers[0].Resources.Limits[GPUResource]; quantity.String() != "1" {
		t.Errorf("limits %v", with.Spec.Containers[0].Resources.Limits)
	}
	if without := NewPod(PodRequest{Namespace: "gr8", Command: "ls"}, "x"); len(without.Spec.Containers[0].Resources.Limits) != 0 {
		t.Errorf("limits %v", without.Spec.Containers[0].Resources.Limits)
	}
}

func TestSandboxResourcesAreCappedAndBurstable(t *testing.T) {
	node := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("16"), corev1.ResourceMemory: resource.MustParse("32Gi")}
	got, err := SandboxResources(node, "", "")
	if err != nil {
		t.Fatal(err)
	}
	check := func(list corev1.ResourceList, name corev1.ResourceName, want string) {
		if quantity := list[name]; quantity.Cmp(resource.MustParse(want)) != 0 {
			t.Errorf("%s %s, want %s", name, quantity.String(), want)
		}
	}
	check(got.Requests, corev1.ResourceCPU, "1")
	check(got.Requests, corev1.ResourceMemory, "1Gi")
	check(got.Limits, corev1.ResourceCPU, "8")
	check(got.Limits, corev1.ResourceMemory, "16Gi")
	// A small node: the request never exceeds the limit.
	small, _ := SandboxResources(corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1"),
		corev1.ResourceMemory: resource.MustParse("1Gi")}, "", "")
	check(small.Requests, corev1.ResourceCPU, "500m")
	check(small.Requests, corev1.ResourceMemory, "512Mi")
	// Given: request and limit alike.
	given, _ := SandboxResources(node, "4", "8Gi")
	check(given.Requests, corev1.ResourceCPU, "4")
	check(given.Limits, corev1.ResourceMemory, "8Gi")
	if _, err := SandboxResources(node, "lots", ""); err == nil {
		t.Error("a bad quantity was accepted")
	}
	// The GPU slot joins the limits without losing them.
	pod := NewPod(PodRequest{Namespace: "gr8", Command: "x", GPU: true, Resources: got}, "s")
	check(pod.Spec.Containers[0].Resources.Limits, corev1.ResourceMemory, "16Gi")
	check(pod.Spec.Containers[0].Resources.Limits, GPUResource, "1")
}

func inHomeOf(home string, names []string) []string {
	var paths []string
	for _, name := range names {
		paths = append(paths, filepath.Join(home, name))
	}
	return paths
}

func TestToolchainsLeaveCredentialsOut(t *testing.T) {
	for _, name := range defaultReadOnly {
		for _, secret := range []string{".cargo", ".npmrc", ".pypirc", ".local/share/uv", ".ssh", ".aws", ".config/gh", ".docker"} {
			if name == secret {
				t.Errorf("every command reads %s, which keeps credentials", name)
			}
		}
	}
	grant := Profile("claude", "/home/u", nil)
	if !reflect.DeepEqual(grant.Directories, []string{"/home/u/.claude", "/home/u/.cache/claude",
		"/home/u/.cache/claude-cli-nodejs", "/home/u/.local/state/claude"}) {
		t.Errorf("claude's directories: %v", grant.Directories)
	}
}

func TestProtectedMadeNamesOnlyNewOnes(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".envrc"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	before := protectedPresent(dir)
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := protectedMade(dir, before); !reflect.DeepEqual(got, []string{".mcp.json"}) {
		t.Errorf("made %v", got)
	}
}

func TestParsePublish(t *testing.T) {
	for spec, want := range map[string]Published{"3000": {3000, 3000}, "8080:3000": {8080, 3000}} {
		if got, err := ParsePublish(spec); err != nil || got != want {
			t.Errorf("%s: %v %v", spec, got, err)
		}
	}
	for _, bad := range []string{"", "x", "0", "70000", "80:", ":80", "1:2:3"} {
		if _, err := ParsePublish(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAgentsAreToldTheyreSandboxed(t *testing.T) {
	got := WithAgentContext([]string{"/home/u/.local/bin/claude", "-p", "hi"}, "")
	if len(got) != 5 || got[1] != "--append-system-prompt" || got[2] != agentContext("") || got[3] != "-p" {
		t.Errorf("claude: %q", got[:2])
	}
	for _, own := range [][]string{{"claude", "--append-system-prompt", "mine"}, {"claude", "--append-system-prompt=mine"}} {
		if got := WithAgentContext(own, ""); !reflect.DeepEqual(got, own) {
			t.Errorf("a user's own flag was overridden: %q", got)
		}
	}
	if got := WithAgentContext([]string{"curl", "-s"}, ""); !reflect.DeepEqual(got, []string{"curl", "-s"}) {
		t.Errorf("curl: %q", got)
	}
	for _, rule := range []string{"gr8 --allow HOST", "--publish PORT", ".git/config", "stand-ins", "an SSH key", "not an interactive shell",
		"--no-gpg-sign"} {
		if !strings.Contains(sandboxContext, rule) {
			t.Errorf("the agent isn't told about %s", rule)
		}
	}
}

func TestARunWithItsOwnProfileSaysSo(t *testing.T) {
	plain := NewPod(PodRequest{Namespace: "gr8", Command: "sh"}, "abcde")
	if _, ok := plain.Labels[LabelRunProfile]; ok {
		t.Error("a run without a profile of its own is labelled to expect one")
	}
	// The node waits for the profile the Pod's label names, which RunSandboxProfile
	// makes. The profile is cluster-scoped and a Pod's name is unique only in its
	// namespace, so two users' runs of the same name get two (podster-g4nm.42).
	names := map[string]bool{}
	for _, namespace := range []string{"gr8-alice", "gr8-bob"} {
		pod := NewPod(PodRequest{Namespace: namespace, Command: "sh", RunProfile: true}, "abcde")
		profile := RunSandboxProfile(namespace, pod.Name, "sh", map[string]any{})
		name := profile["metadata"].(map[string]any)["name"].(string)
		if got := pod.Labels[LabelRunProfile]; got != name {
			t.Errorf("the Pod expects profile %q, but the run's is %q", got, name)
		}
		if errs := validation.IsValidLabelValue(name); len(errs) > 0 {
			t.Errorf("profile name %q isn't a label value: %v", name, errs)
		}
		names[name] = true
	}
	if len(names) != 2 {
		t.Errorf("two users' runs named alike share a profile name: %v", names)
	}
}

func TestARunHasANamespaceOfItsOwn(t *testing.T) {
	pod := NewPod(PodRequest{Namespace: "gr8-alice", Command: "claude", Cluster: true}, "abcde")
	if pod.Labels[LabelCluster] != "true" {
		t.Errorf("the run's Pod doesn't ask gr8s for a namespace: %v", pod.Labels)
	}
	if plain := NewPod(PodRequest{Namespace: "gr8-alice", Command: "claude"}, "abcde"); plain.Labels[LabelCluster] != "" {
		t.Error("--no-cluster still asks for a namespace")
	}
	if got := RunNamespace(pod.Name); got != "run-"+pod.Name {
		t.Errorf("RunNamespace = %q", got)
	}
	if got := RunNamespace(strings.Repeat("x", 70)); len(got) > 63 {
		t.Errorf("RunNamespace is %d long", len(got))
	}
	kubeconfig := RunKubeconfig(pod.Name)
	for _, want := range []string{"server: https://" + RunAPIHost, "certificate-authority: /run/gr8/egress-ca.pem",
		"token: " + runTokenStandIn, "namespace: run-" + pod.Name} {
		if !strings.Contains(kubeconfig, want) {
			t.Errorf("the run's kubeconfig lacks %q:\n%s", want, kubeconfig)
		}
	}
	told := strings.Join(WithAgentContext([]string{"claude"}, "run-"+pod.Name), " ")
	if !strings.Contains(told, "run-"+pod.Name) || !strings.Contains(told, "kubectl") {
		t.Error("the agent isn't told about its namespace")
	}
	// Containers run in the namespace, not in the sandbox, and it's said early.
	for _, want := range []string{"Whenever you need a container", "run it there with kubectl"} {
		if !strings.Contains(told, want) {
			t.Errorf("the agent isn't told %q", want)
		}
	}
	if strings.Index(told, "Containers and Kubernetes") > strings.Index(told, "- Files:") {
		t.Error("the namespace comes after the file limits; it should come right after the network's")
	}
	untold := strings.Join(WithAgentContext([]string{"claude"}, ""), " ")
	if strings.Contains(untold, "kubectl") {
		t.Error("the agent is told of a namespace it hasn't got")
	}
	if !strings.Contains(untold, "no Kubernetes namespace to run a container in") {
		t.Error("an agent without a namespace isn't told it can't run containers")
	}
	if strings.Contains(told+untold, "%!") || strings.Contains(told+untold, ",,") {
		t.Error("the context has a formatting error")
	}
}

func TestAnAgentsOwnHostConfigStaysReadOnlyInItsWritableState(t *testing.T) {
	// ~/.claude is the command's writable state, but its settings' hooks and its
	// plugins run on the host the next time claude starts there (podster-70q1).
	home := "/home/u"
	got := homeProtected("/home/u/.local/bin/claude", home, []string{"/home/u/.claude/", "/home/u/.claude.json"})
	want := []string{"/home/u/.claude/settings.json", "/home/u/.claude/settings.local.json", "/home/u/.claude/plugins"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("homeProtected = %q, want %q", got, want)
	}
	// Only what the run may write needs it; another command has none.
	if got := homeProtected("claude", home, []string{"/home/u/project"}); got != nil {
		t.Errorf("without ~/.claude granted: %q", got)
	}
	if got := homeProtected("curl", home, []string{"/home/u/.claude/"}); got != nil {
		t.Errorf("curl: %q", got)
	}
	dir := t.TempDir()
	present := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(present, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := existing([]string{present, filepath.Join(dir, "plugins")}); !reflect.DeepEqual(got, map[string]bool{present: true}) {
		t.Errorf("existing = %v", got)
	}
}

func TestCodexIsToldItsContextAsDeveloperInstructions(t *testing.T) {
	got := WithAgentContext([]string{"codex", "exec", "hi"}, "run-gr8-codex-abcde")
	if len(got) != 5 || got[1] != "-c" || got[3] != "exec" {
		t.Fatalf("codex: %q", got)
	}
	value, ok := strings.CutPrefix(got[2], "developer_instructions=")
	if !ok || !strings.HasPrefix(value, `"`) || !strings.HasSuffix(value, `"`) {
		t.Fatalf("not a TOML string: %q", got[2])
	}
	// A TOML basic string: no raw newline or unescaped quote inside.
	inner := value[1 : len(value)-1]
	if strings.ContainsAny(inner, "\n\r\t") {
		t.Errorf("raw control characters in %q", inner)
	}
	for i := range len(inner) {
		if inner[i] == '"' && (i == 0 || inner[i-1] != '\\') {
			t.Errorf("unescaped quote at %d in %q", i, inner)
			break
		}
	}
	if !strings.Contains(inner, `\n- Containers and Kubernetes`) || !strings.Contains(inner, `\"could not resolve host\"`) {
		t.Errorf("context not escaped as expected: %q", inner[:120])
	}
	if got := tomlString("a\"b\\c\nd\x01"); got != `"a\"b\\c\nd\u0001"` {
		t.Errorf("tomlString = %s", got)
	}
	// The user's own developer_instructions win, however they pass -c.
	for _, own := range [][]string{
		{"codex", "-c", "developer_instructions=\"mine\""},
		{"codex", "--config", "developer_instructions=\"mine\""},
		{"codex", "-c=developer_instructions=\"mine\""},
		{"codex", "--config=developer_instructions=\"mine\""},
	} {
		if got := WithAgentContext(own, ""); !reflect.DeepEqual(got, own) {
			t.Errorf("a user's own developer_instructions were overridden: %q", got)
		}
	}
	// Another -c doesn't count as theirs.
	if got := WithAgentContext([]string{"codex", "-c", "model=\"o4\""}, ""); len(got) != 5 {
		t.Errorf("another -c stopped the context: %q", got)
	}
}

func TestCodexGetsItsHomeAndItsHostConfigStaysReadOnly(t *testing.T) {
	home := t.TempDir()
	grant := Profile("/usr/bin/codex", home, nil)
	if !slices.Contains(grant.ReadWrite, filepath.Join(home, ".codex")) || !slices.Contains(grant.Directories, filepath.Join(home, ".codex")) {
		t.Errorf("codex's home isn't granted: %+v", grant)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.toml", "work.config.toml"} {
		if err := os.WriteFile(filepath.Join(home, ".codex", name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := homeProtected("codex", home, grant.ReadWrite)
	for _, want := range []string{".codex/config.toml", ".codex/work.config.toml", ".codex/hooks.json", ".codex/.env",
		".codex/rules", ".codex/packages"} {
		if !slices.Contains(got, filepath.Join(home, want)) {
			t.Errorf("%s isn't protected: %q", want, got)
		}
	}
	// A profile file made during the run is told of.
	before := existing(got)
	if err := os.WriteFile(filepath.Join(home, ".codex", "new.config.toml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if made := protectedMadeInHome("codex", home, grant.ReadWrite, before); !reflect.DeepEqual(made, []string{filepath.Join(home, ".codex/new.config.toml")}) {
		t.Errorf("made %q", made)
	}
}

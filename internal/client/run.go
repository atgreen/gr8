package client

import (
	"context"
	"crypto/rand"
	"debug/elf"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/term"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"
	utilexec "k8s.io/client-go/util/exec"

	"github.com/atgreen/gr8/internal/sandbox"
)

// Options are the client's command-line settings.
type Options struct {
	Kubeconfig string
	Node       string
	Namespace  string
	Image      string
	Keep       bool
	Verbose    bool
	ReadOnly   []string
	ReadWrite  []string
	Env        []string
	Allow      []string    // hostnames this run alone may reach
	Publish    []Published // sandbox ports served on this host's loopback
	Hide       []string    // patterns of files the command sees empty, such as .env
	NoDisplay  bool        // withhold the Wayland display
	NoAudio    bool        // withhold the audio sockets
	NoGPU      bool        // withhold the GPU render nodes
	NoCluster  bool        // don't give the run a namespace of its own on gr8s
	ShareHome  bool        // --share-home: run even from $HOME or above it, writing the real home
	Policy     string      // --policy: a policy file, or a name in ~/.config/gr8/policies
	CPU        string      // the command's CPU, request and limit; default SandboxResources
	Memory     string      // the command's memory, request and limit
	Command    []string
	// Placeholders are NAME=VALUE stand-ins the profile sets, such as an API key the
	// node egress proxy overwrites with the real one.
	Placeholders []string
	// PlaceholderFiles are credential files the sandbox sees with stand-in tokens.
	PlaceholderFiles []string
	// policyFile is the policy file this run uses, when it has one.
	policyFile *PolicyFile
	// signingKey is the public half of the key a signingKey credential signs with
	// through the node's agent, or "".
	signingKey string
	// hidden are the paths Hide and the policy's hide name, found at the start.
	hidden []string
}

// Run runs options.Command in a gr8 Pod and returns its exit status.
func Run(options Options) (int, error) {
	started := time.Now()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	// What the run made is removed when it ends, last made first; not when the user
	// leaves its session running (podster-dgi9).
	var cleanups []func()
	left := false
	defer func() {
		for i := len(cleanups) - 1; i >= 0 && !left; i-- {
			cleanups[i]()
		}
	}()
	cleanup := func(step func()) { cleanups = append(cleanups, step) }

	config, clientset, err := clients(options.Kubeconfig)
	if err != nil {
		return 0, err
	}
	identity, err := currentIdentity()
	if err != nil {
		return 0, err
	}
	launcher, err := launcherPath()
	if err != nil {
		return 0, err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return 0, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return 0, err
	}
	if err := checkSharedHome(cwd, home, options.ShareHome); err != nil {
		return 0, err
	}
	policy, values, err := loadPolicy(&options, home, cwd)
	if err != nil {
		return 0, err
	}
	var refuse []string // hosts the user said not to ask about again
	hidePatterns := options.Hide
	if policy != nil {
		refuse = policy.Spec.Refuse
		hidePatterns = append(hidePatterns, policy.Spec.Hide...)
	}
	if options.hidden = ExpandHide(cwd, hidePatterns); len(options.hidden) > 0 {
		var names []string
		for _, path := range options.hidden {
			if relative, err := filepath.Rel(cwd, path); err == nil && !strings.HasPrefix(relative, "..") {
				path = relative
			}
			names = append(names, path)
		}
		fmt.Fprintf(os.Stderr, "gr8: hiding %s from %s\n", strings.Join(names, ", "), filepath.Base(options.Command[0]))
	}
	logins, err := Logins(home)
	if err != nil {
		return 0, err
	}
	node := options.Node
	if node == "" {
		if node, err = localNode(ctx, clientset); err != nil {
			return 0, err
		}
	}
	if err := checkGr8s(ctx, clientset, node); err != nil {
		return 0, err
	}
	if err := ensureNamespace(ctx, clientset, options.Namespace); err != nil {
		return 0, err
	}
	// Sandboxes of the user's that ended with no one to clean them up go now.
	reapEndedRuns(ctx, clientset, options.Namespace, identity.User)

	// The logins this run carries: those stored for its command, applied by their
	// own SecurityProfiles, and those its policy names, applied for it alone. Their
	// hosts are its to reach.
	stored := storedLogins(ctx, clientset, options.Namespace, options.Command[0], logins)
	// One the host holds but the cluster doesn't is offered, on a terminal (podster-pojp).
	if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd())) {
		stored = offerLogins(options, home, filepath.Base(options.Command[0]), logins, stored,
			TerminalConfirm(os.Stdin, os.Stderr))
	}
	var named []string
	if policy != nil {
		for _, name := range policy.Spec.loginNames() {
			if _, ok := logins[name]; !ok {
				return 0, fmt.Errorf("the policy names login %q, which gr8 doesn't know", name)
			}
			if !slices.Contains(stored, name) {
				named = append(named, name)
			}
		}
	}
	carried := append(append([]string{}, stored...), named...)
	for _, name := range carried {
		options.Allow = append(options.Allow, logins[name].Hosts()...)
	}
	options.Allow = append(options.Allow, SignInHosts(logins, options.Command[0], carried)...)
	if !options.NoCluster {
		options.Allow = append(options.Allow, RunAPIHost)
	}

	nodeObject, err := clientset.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return 0, plain(err, "no machine named %s runs sandboxes (gr8 finds this machine's without --node)", node)
		}
		return 0, clusterTrouble("reach the machine "+node, err)
	}
	resources, err := SandboxResources(nodeObject.Status.Allocatable, options.CPU, options.Memory)
	if err != nil {
		return 0, err
	}
	// At a terminal, the user is asked about a host the policy refuses (podster-3zu0).
	interactive := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) &&
		term.IsTerminal(int(os.Stderr.Fd()))
	pod := NewPod(PodRequest{
		Namespace:  options.Namespace,
		Node:       node,
		Image:      options.Image,
		Launcher:   launcher,
		Command:    filepath.Base(options.Command[0]),
		Identity:   identity,
		GPU:        !options.NoGPU && offersGPU(nodeObject),
		Ask:        interactive,
		Resources:  resources,
		RunProfile: policy != nil && policy.Spec.egressJSON() != nil,
		Cluster:    !options.NoCluster,
	}, randomSuffix())
	// The policy goes first, so the command never starts without it.
	if len(options.Allow) > 0 {
		if err := createAllowPolicy(ctx, clientset, options.Namespace, pod.Name, options.Allow); err != nil {
			return 0, err
		}
		options.logf("ClusterNetworkPolicy %s allows %v", AllowPolicyName(options.Namespace, pod.Name), options.Allow)
		if !options.Keep {
			cleanup(func() { deleteAllowPolicy(clientset, options.Namespace, pod.Name) })
		}
	}
	credentials, profile := 0, false
	if policy != nil {
		credentials = len(policy.Spec.valueCredentials())
		profile = credentials > 0 || len(named) > 0
		var loginRules []any
		for _, name := range named {
			loginRules = append(loginRules, LoginRules(name, logins[name])...)
		}
		if err := createPolicyCredentials(ctx, clientset, pod, policy.Spec.valueCredentials(), values, policy.standIns, loginRules); err != nil {
			deletePolicyCredentials(clientset, pod, credentials, true)
			return 0, err
		}
		if !options.Keep {
			cleanup(func() { deletePolicyCredentials(clientset, pod, credentials, profile) })
		}
	}
	// The run's SandboxProfile narrows hosts the allow policy opens, as egress.binaries
	// does, so it goes first too: made after the Pod, a quick command could reach a host
	// with a program the profile refuses before the node knew it.
	if policy != nil {
		if egress := policy.Spec.egressJSON(); egress != nil {
			if err := postObject(ctx, clientset, sandboxProfiles,
				RunSandboxProfile(pod.Namespace, pod.Name, filepath.Base(options.Command[0]), egress), "the policy's per-program network rules"); err != nil {
				return 0, err
			}
			if !options.Keep {
				cleanup(func() { deleteRunSandboxProfile(clientset, pod.Namespace, pod.Name) })
			}
		}
	}
	pod, err = clientset.CoreV1().Pods(options.Namespace).Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		return 0, clusterTrouble("start the sandbox", err)
	}
	options.logf("Pod %s/%s on node %s", pod.Namespace, pod.Name, node)
	if !options.Keep {
		cleanup(func() { deletePod(clientset, pod) })
	}
	if policy != nil {
		adoptPolicyCredentials(ctx, clientset, pod, credentials, profile)
	}
	if err := waitRunning(ctx, clientset, pod); err != nil {
		return 0, err
	}
	stopPublishing, err := publish(ctx, config, clientset, pod, options.Publish)
	if err != nil {
		return 0, err
	}
	cleanup(stopPublishing)
	// What policy refuses the run is asked about as it happens, at a terminal, and told
	// at its end, with an offer to allow it.
	var gate *terminalGate
	var onPending func(string)
	var madePolicy atomic.Bool
	if interactive {
		gate = newTerminalGate(os.Stdin, os.Stdout, func() (int, int) {
			width, height, _ := term.GetSize(int(os.Stdout.Fd()))
			return width, height
		}, nil)
		command := filepath.Base(options.Command[0])
		onPending = func(host string) {
			// A host the user said not to ask about again is refused without a word.
			answer := byte('n')
			if !refusedBy(refuse, host) {
				answer = gate.Ask(fmt.Sprintf("%s wants %s, which its policy doesn't allow.", command, host),
					" Allow [o]nce, [a]lways, [n]o, [d]eny always?", "oand", 'n')
			}
			made, err := decideRunHost(ctx, clientset, options.Namespace, pod.Name, host, answer == 'o' || answer == 'a')
			if made {
				madePolicy.Store(true)
			}
			switch {
			case err == nil && answer == 'a':
				err = allowInPolicy([]string{host}, options.policyFile, command, home)
			case err == nil && answer == 'd':
				err = refuseInPolicy([]string{host}, options.policyFile, command, home)
			}
			if err != nil {
				gate.Say(fmt.Sprintf("%s: %v", host, err))
			}
		}
	}
	refused := watchRefusals(ctx, clientset, options.Namespace, pod.Spec.NodeName, pod.Name, onPending)
	cleanup(func() {
		if madePolicy.Load() {
			deleteAllowPolicy(clientset, options.Namespace, pod.Name)
		}
	})

	grant := Profile(options.Command[0], home, clusterProfiles(ctx, clientset, options.Namespace))
	if policy != nil {
		grant = policy.withGrant(grant, home)
	}
	options.ReadOnly = append(grant.ReadOnly, options.ReadOnly...)
	options.ReadOnly = append(options.ReadOnly, CommandInHome(options.Command[0], home)...)
	options.ReadWrite = append(grant.ReadWrite, options.ReadWrite...)
	// The command's own configuration that runs commands later stays read-only inside
	// its writable state; one it makes is told of at the end (podster-70q1).
	homeProtect := homeProtected(options.Command[0], home, options.ReadWrite)
	homeProtectedBefore := existing(homeProtect)
	for _, path := range homeProtect {
		if homeProtectedBefore[path] {
			options.ReadOnly = append(options.ReadOnly, path)
		}
	}
	for _, directory := range grant.Directories {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return 0, err
		}
	}
	// A git worktree's repository, and the state tools keep beside it, lie outside it.
	for _, shared := range WorktreeShared(cwd) {
		// Never all of home, however a .git file came to name it (podster-1gmg.2).
		if !within(home, shared) {
			options.ReadWrite = append(options.ReadWrite, shared)
		}
	}
	options.PlaceholderFiles = grant.Placeholders
	for name, value := range grant.Env {
		options.Placeholders = append(options.Placeholders, name+"="+value)
	}
	// Each login's file, as the sandbox sees it, holds stand-ins at its token keys;
	// while the command runs, the host's copy and the Secret are kept in step.
	for _, name := range carried {
		options.PlaceholderFiles = append(options.PlaceholderFiles, logins[name].PlaceholderArg(home))
		go syncLogin(ctx, clientset, options.Namespace, name, logins[name], home)
	}
	// The run's own namespace: the sandbox's kubeconfig names it, unless the user passed
	// a KUBECONFIG of their own for another cluster, or gr8s made none.
	if !options.NoCluster && !runNamespaceReady(ctx, clientset, options.Namespace, pod.Name) {
		options.logf("gr8s gave this run no namespace of its own")
		options.NoCluster = true
	}
	if !options.NoCluster && !slices.Contains(options.Env, "KUBECONFIG") {
		path, err := writeRunKubeconfig(home, pod.Name)
		if err != nil {
			return 0, fmt.Errorf("the run's kubeconfig: %w", err)
		}
		cleanup(func() { _ = os.Remove(path) })
		options.ReadOnly = append(options.ReadOnly, path)
		options.Placeholders = append(options.Placeholders, "KUBECONFIG="+path)
	}
	protectedBefore := protectedPresent(cwd)
	facts := RunFacts{Command: filepath.Base(options.Command[0]), Run: pod.Name, Dir: cwd}
	if policy != nil && policy.Spec.Run.Before != "" {
		if failed, err := runScript(ctx, policy.Spec.Run.Before, facts, false); err != nil || failed != 0 {
			return 0, fmt.Errorf("the policy's run.before script failed (%s), so %s didn't run", scriptFailure(failed, err), facts.Command)
		}
	}
	argv := append([]string{HostRoot + launcher, sandbox.Internal, "launch", "--cwd", cwd, "--home", home},
		launchFlags(options)...)
	clusterNamespace := ""
	if !options.NoCluster {
		clusterNamespace = RunNamespace(pod.Name)
	}
	argv = append(append(argv, "--"), WithAgentContext(options.Command, clusterNamespace)...)
	var status int
	if interactive {
		// At a terminal the command runs in a session the Pod keeps, which outlives
		// the connection (podster-dgi9).
		status, left, err = runSession(ctx, config, clientset, pod, argv[0], argv, gate)
		if left {
			gate.Detach()
			leftRunning(pod)
			return 0, nil
		}
	} else {
		status, err = execInPod(ctx, config, clientset, pod, argv, gate)
	}
	var ask func(string) bool
	switch {
	case gate != nil:
		// The terminal's keys now come from the gate, which no longer feeds the command.
		gate.Detach()
		ask = TerminalAsk(gate.After(), os.Stderr)
	case term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd())):
		ask = TerminalAsk(os.Stdin, os.Stderr)
	}
	// After runs only for a command that ran: one that couldn't start has no status.
	if policy != nil && policy.Spec.Run.After != "" && err == nil {
		facts.Exit = status
		if failed, err := runScript(ctx, policy.Spec.Run.After, facts, true); err != nil || failed != 0 {
			fmt.Fprintf(os.Stderr, "gr8: the policy's run.after script failed (%s)\n", scriptFailure(failed, err))
		}
	}
	for _, name := range protectedMade(cwd, protectedBefore) {
		fmt.Fprintf(os.Stderr, "gr8: %s made %s, which can run commands later, outside the sandbox: check it before you trust it\n",
			filepath.Base(options.Command[0]), name)
	}
	for _, path := range protectedMadeInHome(options.Command[0], home, options.ReadWrite, homeProtectedBefore) {
		fmt.Fprintf(os.Stderr, "gr8: %s made %s, which can run commands later, outside the sandbox: check it before you trust it\n",
			filepath.Base(options.Command[0]), path)
	}
	refusals := refused.Stop()
	record := RunRecord{Start: started, End: time.Now(), Dir: cwd, Command: options.Command, Exit: status,
		Pod: pod.Name, Reached: refused.Reached()}
	programRefusals := refused.ProgramRefusals()
	if len(refusals)+len(programRefusals) > 0 {
		record.Refused = map[string]int{}
		for _, refusal := range refusals {
			record.Refused[refusal.Host] = refusal.Count
		}
		for _, refusal := range programRefusals {
			record.Refused[refusal.Host+" by "+refusal.Program] += refusal.Count
		}
	}
	if err := appendHistory(home, record); err != nil {
		options.logf("no history for this run: %v", err)
	}
	fmt.Fprint(os.Stderr, ProgramRefusalFooter(programRefusals))
	offerToAllow(notRefusedBy(refuse, refusals), options.policyFile, options.Command[0], home, ask)
	return status, err
}

// offersGPU says whether node offers GPU render nodes to Pods.
func offersGPU(node *corev1.Node) bool {
	quantity, ok := node.Status.Allocatable[GPUResource]
	return ok && !quantity.IsZero()
}

// loadPolicy finds, approves and reads the command's policy, if it has one, and
// folds what it says into options: hosts into Allow (with its credentials' hosts),
// and its desktop and resources where no flag already says. It reads each
// credential's real value now, so a missing one stops the run before it starts.
func loadPolicy(options *Options, home, cwd string) (*Policy, []string, error) {
	file, found, err := FindPolicy(options.Policy, options.Command[0], home, cwd)
	if err != nil || !found {
		return nil, nil, err
	}
	raw, err := os.ReadFile(file.Path)
	if err != nil {
		return nil, nil, err
	}
	policy, err := ParsePolicy(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file.Path, err)
	}
	ask := func(string) bool { return false }
	if term.IsTerminal(int(os.Stdin.Fd())) {
		ask = TerminalAsk(os.Stdin, os.Stderr)
	}
	if err := ApprovePolicy(file, raw, home, ask); err != nil {
		return nil, nil, err
	}
	options.logf("policy %s", file.Path)
	file.approved = raw
	options.policyFile = &file
	var values []string
	for _, credential := range policy.Spec.valueCredentials() {
		value, err := CredentialValue(credential.From, home, os.Getenv)
		if err != nil {
			return nil, nil, err
		}
		if credential.Kind == CredentialClientCertificate {
			if credential.KeyFrom != "" {
				key, err := CredentialValue(credential.KeyFrom, home, os.Getenv)
				if err != nil {
					return nil, nil, err
				}
				value += "\n" + key
			}
			if _, _, err := ClientCertificatePEM(value); err != nil {
				return nil, nil, fmt.Errorf("%s: %w", credential.From, err)
			}
		}
		if credential.Kind == CredentialSSHKey {
			source := credential.KnownHostsFrom
			if source == "" {
				source = "file:~/.ssh/known_hosts"
			}
			known, err := CredentialValue(source, home, os.Getenv)
			if err != nil {
				return nil, nil, fmt.Errorf("the known keys of %v: %w (ssh-keyscan HOST >> ~/.ssh/known_hosts adds one)",
					credential.Hosts, err)
			}
			value += "\n" + known
			if _, _, err := SSHKeyBundle(value); err != nil {
				return nil, nil, fmt.Errorf("%s: %w", credential.From, err)
			}
		}
		if credential.Kind == CredentialSigningKey {
			if options.signingKey, err = SigningPublicKey(value); err != nil {
				return nil, nil, fmt.Errorf("%s: %w", credential.From, err)
			}
			// The sandbox sees this host's /, so the node's agent is here or nowhere.
			if !isSocket(sandbox.AgentSocket) {
				return nil, nil, fmt.Errorf("%s: a signingKey needs the node's signing agent at %s, which this "+
					"host's gr8s doesn't serve (it came with SigningKey, podster-0ii.4)", credential.From, sandbox.AgentSocket)
			}
		}
		values = append(values, value)
		options.Allow = append(options.Allow, credential.Hosts...)
	}
	policy.mintStandIns()
	options.Allow = append(options.Allow, policy.Spec.Hosts...)
	if desktop := policy.Spec.Desktop; desktop != nil {
		options.NoDisplay = options.NoDisplay || (desktop.Display != nil && !*desktop.Display)
		options.NoAudio = options.NoAudio || (desktop.Audio != nil && !*desktop.Audio)
		options.NoGPU = options.NoGPU || (desktop.GPU != nil && !*desktop.GPU)
	}
	if options.CPU == "" {
		options.CPU = policy.Spec.Resources.CPU
	}
	if options.Memory == "" {
		options.Memory = policy.Spec.Resources.Memory
	}
	return &policy, values, nil
}

// withGrant adds the policy's home paths, environment and credential stand-ins to
// what the command's SandboxProfile grants.
func (policy *Policy) withGrant(grant Grant, home string) Grant {
	inHome := func(paths []string) []string {
		var out []string
		for _, path := range paths {
			out = append(out, filepath.Join(home, path))
		}
		return out
	}
	spec := policy.Spec
	grant.ReadOnly = append(grant.ReadOnly, inHome(spec.Home.ReadOnly)...)
	grant.ReadWrite = append(grant.ReadWrite, inHome(spec.Home.ReadWrite)...)
	grant.Directories = append(grant.Directories, homeDirectories(home, spec.Home.ReadWrite)...)
	grant.Placeholders = append(grant.Placeholders, inHome(spec.Home.Placeholders)...)
	env := map[string]string{}
	for name, value := range grant.Env {
		env[name] = value
	}
	for name, value := range spec.Env {
		env[name] = value
	}
	for i, credential := range spec.valueCredentials() {
		if credential.Env != "" {
			env[credential.Env] = policy.standIn(i)
		}
	}
	grant.Env = env
	return grant
}

// StandIn is what a sandbox holds in place of a credential, which the node egress
// proxy recognizes (podster-wv1w.12).
const StandIn = "gr8s-injected"

func (options Options) logf(format string, arguments ...any) {
	if options.Verbose {
		fmt.Fprintf(os.Stderr, "gr8: "+format+"\n", arguments...)
	}
}

func launchFlags(options Options) []string {
	var flags []string
	for _, path := range options.ReadOnly {
		flags = append(flags, "--ro", absolute(path))
	}
	for _, path := range options.ReadWrite {
		flags = append(flags, "--rw", absolute(path))
	}
	for _, path := range options.hidden {
		flags = append(flags, "--hide", path)
	}
	for _, entry := range SelectEnv(os.Environ(), options.Env) {
		flags = append(flags, "--env", entry)
	}
	for _, entry := range options.Placeholders {
		flags = append(flags, "--env", entry)
	}
	for _, path := range options.PlaceholderFiles {
		flags = append(flags, "--placeholder", path)
	}
	desktop := DesktopFor(os.Getenv, os.Getuid(), !options.NoDisplay, !options.NoAudio, isSocket)
	for _, socket := range desktop.Sockets {
		flags = append(flags, "--socket", socket)
	}
	for _, entry := range desktop.Env {
		flags = append(flags, "--env", entry)
	}
	if options.signingKey != "" {
		flags = append(flags, "--agent", sandbox.AgentSocket)
		for _, entry := range SigningEnv(options.signingKey) {
			flags = append(flags, "--env", entry)
		}
	}
	return append(flags, "--trust", TrustMount+"/"+TrustFile)
}

func absolute(path string) string {
	if resolved, err := filepath.Abs(path); err == nil {
		return resolved
	}
	return path
}

func currentIdentity() (Identity, error) {
	current, err := user.Current()
	if err != nil {
		return Identity{}, err
	}
	identity := Identity{User: current.Username, UID: int64(os.Getuid()), GID: int64(os.Getgid())}
	groups, err := os.Getgroups()
	if err != nil {
		return Identity{}, err
	}
	for _, group := range groups {
		identity.Groups = append(identity.Groups, int64(group))
	}
	return identity, nil
}

// launcherPath is this binary's real path on the host, which the Pod reaches
// under HostRoot.
func launcherPath() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	path, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return "", err
	}
	return path, checkStaticLauncher(path)
}

// checkStaticLauncher refuses a launcher at PATH that is dynamically linked: the Pod
// runs it in an image with no dynamic loader, where its exec fails as "no such file
// or directory" and the run only as "container is in CONTAINER_EXITED state"
// (podster-hkp2). A plain go build links dynamically; make and the releases don't.
func checkStaticLauncher(path string) error {
	file, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	defer file.Close()
	for _, program := range file.Progs {
		if program.Type == elf.PT_INTERP {
			return fmt.Errorf("%s is dynamically linked, but the sandbox runs it with no dynamic loader: build gr8 with make, or with CGO_ENABLED=0 go build", path)
		}
	}
	return nil
}

func localNode(ctx context.Context, clientset kubernetes.Interface) (string, error) {
	nodes, err := clientset.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return "", clusterTrouble("find this machine in gr8s", err)
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	var local []net.IP
	for _, address := range addresses {
		if network, ok := address.(*net.IPNet); ok {
			local = append(local, network.IP)
		}
	}
	return LocalNode(nodes.Items, local)
}

func ensureNamespace(ctx context.Context, clientset kubernetes.Interface, name string) error {
	_, err := clientset.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = clientset.CoreV1().Namespaces().Create(ctx, NewNamespace(name), metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			return nil
		}
	}
	if err != nil {
		return clusterTrouble("set up the sandbox's namespace "+name, err)
	}
	return nil
}

func randomSuffix() string {
	const alphabet = "bcdfghjklmnpqrstvwxz2456789"
	bytes := make([]byte, 5)
	_, _ = rand.Read(bytes)
	for i, b := range bytes {
		bytes[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(bytes)
}

func waitRunning(ctx context.Context, clientset kubernetes.Interface, pod *corev1.Pod) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	pods := clientset.CoreV1().Pods(pod.Namespace)
	var last *corev1.Pod
	var runningSince time.Time
	for {
		current, err := pods.Get(ctx, pod.Name, metav1.GetOptions{})
		if err == nil {
			last = current
			switch current.Status.Phase {
			case corev1.PodRunning:
				if runningSince.IsZero() {
					runningSince = time.Now()
				}
				// A node that predates the gate never reports it.
				ready, reported := networkReady(current)
				if ready || !reported && time.Since(runningSince) > legacyNetworkGrace {
					return nil
				}
			case corev1.PodFailed, corev1.PodSucceeded:
				return plain(fmt.Errorf("Pod %s/%s: %s", pod.Namespace, pod.Name, podProblem(current)),
					"the sandbox stopped before the command started"+verboseHint)
			}
		}
		select {
		case <-ctx.Done():
			return plain(fmt.Errorf("Pod %s/%s: %s", pod.Namespace, pod.Name, podProblem(last)),
				"the sandbox didn't start within 2 minutes"+verboseHint)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// legacyNetworkGrace is how long a running Pod whose node never reports NetworkReady
// is given before the command starts anyway.
const legacyNetworkGrace = 2 * time.Second

// networkReady says whether pod is Ready, which waits for its NetworkReady gate, and
// whether its node reports that gate at all.
func networkReady(pod *corev1.Pod) (ready, reported bool) {
	for _, condition := range pod.Status.Conditions {
		switch condition.Type {
		case corev1.PodReady:
			ready = condition.Status == corev1.ConditionTrue
		case NetworkReady:
			reported = true
		}
	}
	return ready, ready || reported
}

func podProblem(pod *corev1.Pod) string {
	if pod == nil {
		return "no status"
	}
	for _, condition := range pod.Status.Conditions {
		if condition.Type == NetworkReady && condition.Status != corev1.ConditionTrue {
			return "its network policy is not in place: " + condition.Message
		}
	}
	for _, status := range pod.Status.ContainerStatuses {
		if waiting := status.State.Waiting; waiting != nil && waiting.Reason != "" {
			return waiting.Reason + ": " + waiting.Message
		}
		if terminated := status.State.Terminated; terminated != nil {
			return fmt.Sprintf("%s (exit %d): %s", terminated.Reason, terminated.ExitCode, terminated.Message)
		}
	}
	return string(pod.Status.Phase) + " " + pod.Status.Message
}

// deletePod deletes pod, trying again for a minute when the cluster can't be reached,
// as just after a laptop wakes: a Pod left behind is a sandbox left running.
func deletePod(clientset kubernetes.Interface, pod *corev1.Pod) {
	for delay, deadline := time.Second, time.Now().Add(time.Minute); ; delay = min(2*delay, 10*time.Second) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := clientset.CoreV1().Pods(pod.Namespace).Delete(ctx, pod.Name,
			metav1.DeleteOptions{GracePeriodSeconds: ptr(int64(0))})
		cancel()
		if err == nil || apierrors.IsNotFound(err) || time.Now().After(deadline) {
			return
		}
		time.Sleep(delay)
	}
}

func execInPod(ctx context.Context, config *rest.Config, clientset kubernetes.Interface,
	pod *corev1.Pod, argv []string, gate *terminalGate) (int, error) {
	tty := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	request := clientset.CoreV1().RESTClient().Post().
		Resource("pods").Namespace(pod.Namespace).Name(pod.Name).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: ContainerName,
			Command:   argv,
			Stdin:     true,
			Stdout:    true,
			Stderr:    !tty,
			TTY:       tty,
		}, scheme.ParameterCodec)
	executor, err := remotecommand.NewSPDYExecutor(config, "POST", request.URL())
	if err != nil {
		return 0, err
	}
	streams := remotecommand.StreamOptions{Stdin: os.Stdin, Stdout: os.Stdout}
	if tty {
		state, err := term.MakeRaw(int(os.Stdin.Fd()))
		if err != nil {
			return 0, err
		}
		defer term.Restore(int(os.Stdin.Fd()), state)
		sizes := newTerminalSizes(int(os.Stdout.Fd()))
		defer sizes.stop()
		streams.Tty = true
		streams.TerminalSizeQueue = sizes
		if gate != nil {
			// The gate's questions go between the terminal and the command, which
			// redraws its screen after one.
			gate.redraw = sizes.nudge
			stdin, done := gate.Attempt()
			defer done()
			streams.Stdin, streams.Stdout = stdin, gate
		}
	} else {
		streams.Stderr = os.Stderr
		// Without a terminal, ^C reaches gr8, not the command: end the
		// stream, and the Pod's deletion stops the command.
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt)
		defer stop()
	}
	err = executor.StreamWithContext(ctx, streams)
	var exit utilexec.CodeExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exit):
		return exit.ExitStatus(), nil
	case ctx.Err() != nil:
		return 130, nil
	default:
		return 0, plain(err, "lost the connection to the sandbox while the command ran"+verboseHint)
	}
}

// terminalSizes reports the local terminal's size at start and on SIGWINCH.
type terminalSizes struct {
	fd      int
	signals chan os.Signal
	sizes   chan remotecommand.TerminalSize
	done    chan struct{}
}

func newTerminalSizes(fd int) *terminalSizes {
	sizes := &terminalSizes{
		fd:      fd,
		signals: make(chan os.Signal, 1),
		sizes:   make(chan remotecommand.TerminalSize, 1),
		done:    make(chan struct{}),
	}
	signal.Notify(sizes.signals, syscall.SIGWINCH)
	sizes.signals <- syscall.SIGWINCH
	go func() {
		for {
			select {
			case <-sizes.done:
				return
			case <-sizes.signals:
				if width, height, err := term.GetSize(fd); err == nil {
					select {
					case sizes.sizes <- remotecommand.TerminalSize{Width: uint16(width), Height: uint16(height)}:
					case <-sizes.done:
						return
					}
				}
			}
		}
	}()
	return sizes
}

func (sizes *terminalSizes) Next() *remotecommand.TerminalSize {
	select {
	case size := <-sizes.sizes:
		return &size
	case <-sizes.done:
		return nil
	}
}

// nudge reports the terminal a row shorter, then as it is, so a full-screen program
// draws its screen again after gr8 wrote across it.
func (sizes *terminalSizes) nudge() {
	width, height, err := term.GetSize(sizes.fd)
	if err != nil || height < 2 {
		return
	}
	go func() {
		for _, rows := range []int{height - 1, height} {
			select {
			case sizes.sizes <- remotecommand.TerminalSize{Width: uint16(width), Height: uint16(rows)}:
			case <-sizes.done:
				return
			}
		}
	}()
}

func (sizes *terminalSizes) stop() {
	signal.Stop(sizes.signals)
	close(sizes.done)
}

// clients loads kubeconfig (or $GR8_KUBECONFIG, then the one gr8 setup wrote, then
// $KUBECONFIG, then ~/.kube/config) into a REST config and clientset.
func clients(kubeconfig string) (*rest.Config, *kubernetes.Clientset, error) {
	if home, err := os.UserHomeDir(); err == nil {
		kubeconfig = DefaultKubeconfig(kubeconfig, os.Getenv, home)
	}
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		&clientcmd.ClientConfigLoadingRules{
			ExplicitPath: kubeconfig,
			Precedence:   clientcmd.NewDefaultClientConfigLoadingRules().Precedence,
		}, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		if kubeconfig == "" {
			return nil, nil, plain(err, "gr8 has no credential for gr8s, which runs the sandbox (gr8 --setup gets one)")
		}
		return nil, nil, plain(err, "can't read gr8's credential for gr8s, %s (gr8 --setup writes a new one)", kubeconfig)
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, nil, err
	}
	return config, clientset, nil
}

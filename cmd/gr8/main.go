// gr8 runs a command as though directly, but in a sandboxed Pod on the
// local gr8s node: subject to NetworkPolicy, visible in the dashboard, and
// confined by Landlock to the working directory.
//
//	gr8 [flags] COMMAND [ARG...]
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/atgreen/gr8/internal/client"
	"github.com/atgreen/gr8/internal/sandbox"
)

// version is the release, set at build time with -ldflags "-X main.version=...".
var version = "dev"

type stringList []string

func (list *stringList) String() string     { return fmt.Sprint(*list) }
func (list *stringList) Set(s string) error { *list = append(*list, s); return nil }

func main() {
	// The Pod runs this same binary: "hold" as the container's process, and
	// "launch" then "enter" and "confine" around the command, each after
	// --internal, so no command of those names is ever mistaken for one.
	if len(os.Args) > 2 && os.Args[1] == sandbox.Internal {
		switch os.Args[2] {
		case "hold":
			os.Exit(sandbox.Hold())
		case "launch":
			os.Exit(sandbox.Launch(os.Args[3:]))
		case "enter":
			os.Exit(sandbox.Enter(client.HostRoot, os.Args[3:]))
		case "confine":
			os.Exit(sandbox.Confine(os.Args[3:]))
		case "attach":
			os.Exit(sandbox.Attach(os.Args[3:]))
		}
		fmt.Fprintf(os.Stderr, "gr8: no internal mode %q\n", os.Args[2])
		os.Exit(sandbox.ExitCannotRun)
	}
	// In a Pod gr8 didn't make, gr8 is the container's first process around the
	// command (multigr8-1uy.5); gr8s fences the rest from the run's Gr8Run.
	if len(os.Args) > 1 && os.Args[1] == "--in-pod" {
		os.Exit(client.InPod(os.Args[2:]))
	}
	// Where a Pod may mount no image, an init container puts gr8 in an emptyDir
	// for the agent's container (multigr8-1uy.14).
	if len(os.Args) > 1 && os.Args[1] == "--install" {
		os.Exit(client.Install(os.Args[2:]))
	}
	os.Exit(run())
}

func run() int {
	var options client.Options
	var readOnly, readWrite, env, allow, publishes, hides stringList
	var login, logout string
	var logins, setup, sessions, history, historyVerify, showVersion, dashboard bool
	var attach string
	flags := flag.NewFlagSet("gr8", flag.ExitOnError)
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "usage: gr8 [flags] COMMAND [ARG...]\n\n"+
			"Run COMMAND in a sandboxed Pod on this host's gr8s node. It sees the host's\n"+
			"files, may write only the working directory, may reach only the hostnames a\n"+
			"ClusterNetworkPolicy or --allow permits, and gets the Wayland display, audio\n"+
			"and GPU.\n\n")
		flags.PrintDefaults()
	}
	flags.StringVar(&options.Kubeconfig, "kubeconfig", "", "kubeconfig file (default: $GR8_KUBECONFIG, then ~/.config/gr8/kubeconfig, then $KUBECONFIG, then ~/.kube/config)")
	flags.BoolVar(&setup, "setup", false, "get your gr8 credential from this machine's gr8s node, starting it with sudo if it isn't running, then run COMMAND if given")
	flags.StringVar(&options.Node, "node", "", "node to run on (default: the node with this host's address)")
	flags.StringVar(&options.Namespace, "namespace", "", "namespace for the Pod (default: the kubeconfig's when it is gr8 or gr8-*, else gr8)")
	flags.StringVar(&options.Image, "image", client.DefaultImage, "container image (its files are not used)")
	flags.BoolVar(&options.Keep, "keep", false, "keep the Pod after the command exits")
	flags.BoolVar(&options.NoDisplay, "no-display", false, "withhold the Wayland display")
	flags.BoolVar(&options.NoAudio, "no-audio", false, "withhold audio (and the microphone)")
	flags.BoolVar(&options.NoGPU, "no-gpu", false, "withhold the GPU render nodes")
	flags.BoolVar(&options.NoCluster, "no-cluster", false, "don't give the run a namespace of its own on gr8s, for the command's kubectl")
	flags.BoolVar(&options.ShareHome, "share-home", false, "run even from your home directory or above it, letting the command write your real home (gr8's policies, ~/.ssh and shell startup files stay read-only)")
	flags.StringVar(&options.Policy, "policy", "", "the policy `FILE`, or a name in ~/.config/gr8/policies (default: the command's own)")
	flags.StringVar(&options.CPU, "cpu", "", "the command's CPUs, e.g. 4 or 500m (default: 1, up to half the node's)")
	flags.StringVar(&options.Memory, "memory", "", "the command's memory, e.g. 8Gi (default: 1Gi, up to half the node's)")
	flags.BoolVar(&options.Verbose, "v", false, "report the Pod gr8 creates, and the Pod, node and gr8s detail behind an error")
	flags.StringVar(&login, "login", "", "move the `NAME`d login (claude, codex, gemini, copilot, opencode-chatgpt, ...; see gr8 --logins) into the cluster")
	flags.StringVar(&logout, "logout", "", "remove the `NAME`d login from the cluster")
	flags.BoolVar(&logins, "logins", false, "list the logins gr8 knows and which are stored")
	flags.StringVar(&attach, "attach", "", "come back to the running command in the run `POD` (see --sessions)")
	flags.BoolVar(&sessions, "sessions", false, "list your runs, which --attach comes back to")
	flags.BoolVar(&dashboard, "dashboard", false, "open the gr8s dashboard as you, with gr8's kubeconfig; ARGs after -- go to gr8s dashboard, such as -- --port N")
	flags.BoolVar(&history, "history", false, "list your last gr8 runs: what each reached and was refused")
	flags.BoolVar(&historyVerify, "history-verify", false, "check that your run history is as gr8 wrote it")
	flags.Var(&readOnly, "ro", "also allow reading `PATH` (repeatable)")
	flags.Var(&readWrite, "rw", "also allow writing `PATH` (repeatable)")
	flags.Var(&allow, "allow", "also allow reaching `HOSTNAME` (repeatable; *.example.com for subdomains)")
	flags.Var(&hides, "hide", "show the command `PATH` (or a pattern, such as .env* or *.pem at any depth) empty and read-only (repeatable)")
	flags.Var(&publishes, "publish", "serve the sandbox's `PORT`, or HOST:SANDBOX, on this machine's 127.0.0.1 (repeatable)")
	flags.Var(&env, "env", "also pass environment variable `NAME` (repeatable)")
	flags.BoolVar(&showVersion, "version", false, "print gr8's version")
	_ = flags.Parse(os.Args[1:])
	if showVersion {
		fmt.Println(version)
		return 0
	}
	if history || historyVerify {
		// The history is gr8's own, on this host: no cluster needed.
		home, _ := os.UserHomeDir()
		records, err := client.ReadHistory(home)
		if history {
			client.PrintHistory(os.Stdout, records, 20)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8: %v\n", err)
			return 1
		}
		if historyVerify {
			fmt.Printf("gr8: the history's %d runs are as gr8 wrote them\n", len(records))
		}
		return 0
	}
	// With no kubeconfig at all, set this machine up rather than fail: installing gr8
	// asked for it. Setup makes it a node only when it isn't one already.
	home, _ := os.UserHomeDir()
	if !setup && client.NeedsSetup(options.Kubeconfig, os.Getenv, home) {
		setup = true
	}
	if setup {
		if err := client.Setup(home); err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --setup: %s\n", client.Explain(err, options.Verbose))
			return 1
		}
		if flags.NArg() == 0 && login == "" && logout == "" && !logins && attach == "" && !sessions && !dashboard {
			return 0
		}
	}
	if dashboard {
		gr8s, err := exec.LookPath("gr8s")
		if err == nil {
			err = syscall.Exec(gr8s, append([]string{"gr8s"}, client.DashboardArgs(options.Kubeconfig, os.Getenv, home, flags.Args())...), os.Environ())
		}
		fmt.Fprintf(os.Stderr, "gr8 --dashboard: %v\n", err)
		return 1
	}
	if options.Namespace == "" {
		options.Namespace = client.DefaultNamespace(options.Kubeconfig)
	}
	switch {
	case login != "":
		if err := client.StoreLogin(options.Kubeconfig, options.Namespace, login); err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --login %s: %s\n", login, client.Explain(err, options.Verbose))
			return 1
		}
		fmt.Printf("gr8: %s's login is in the cluster; sandboxed runs of it hold stand-in tokens\n", login)
		return 0
	case logout != "":
		if err := client.RemoveLogin(options.Kubeconfig, options.Namespace, logout); err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --logout %s: %s\n", logout, client.Explain(err, options.Verbose))
			return 1
		}
		fmt.Printf("gr8: %s's login is gone from the cluster (its own file on this host is untouched)\n", logout)
		return 0
	case attach != "":
		status, err := client.Attach(options.Kubeconfig, options.Namespace, attach)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --attach %s: %s\n", attach, client.Explain(err, options.Verbose))
			return sandbox.ExitCannotRun
		}
		return status
	case sessions:
		lines, err := client.Sessions(options.Kubeconfig, options.Namespace)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --sessions: %s\n", client.Explain(err, options.Verbose))
			return 1
		}
		for _, line := range lines {
			fmt.Println(line)
		}
		return 0
	case logins:
		lines, err := client.ListLogins(options.Kubeconfig, options.Namespace)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8 --logins: %s\n", client.Explain(err, options.Verbose))
			return 1
		}
		for _, line := range lines {
			fmt.Println(line)
		}
		return 0
	}
	if flags.NArg() == 0 {
		flags.Usage()
		return 2
	}
	options.ReadOnly, options.ReadWrite, options.Env, options.Allow = readOnly, readWrite, env, allow
	options.Hide = hides
	for _, spec := range publishes {
		published, err := client.ParsePublish(spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gr8: %v\n", err)
			return 2
		}
		options.Publish = append(options.Publish, published)
	}
	options.Command = flags.Args()

	status, err := client.Run(options)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gr8: %s\n", client.Explain(err, options.Verbose))
		return sandbox.ExitCannotRun
	}
	return status
}

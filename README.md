# gr8

[![CI](https://github.com/atgreen/gr8/actions/workflows/test.yml/badge.svg)](https://github.com/atgreen/gr8/actions/workflows/test.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Run AI agents on your machine. Keep control of what they can do.**

gr8 is a native Linux sandbox for coding agents and arbitrary commands, with eBPF-enforced networking, filesystem isolation and credential protection.

```sh
gr8 claude
```

Keep your terminal, your tools, your source code, your desktop and your GPU. No VM, no images to build, no separate development environment.

Your agent runs locally. Its permissions are not yours.

<p align="center">
  <img src="docs/demo.gif" width="100%" alt="A terminal on a fresh Fedora machine. One curl command installs gr8 and gr8s, and gr8 --login claude moves Claude's login into gr8s. gr8 bash opens a sandbox shell in the project directory: git and kubectl come from the host, a file written there lands in the real project, and the home directory is private to the run, with none of the host's dotfiles or secrets. gr8 claude starts Claude Code, which says hello; its credentials file holds only the stand-in token gr8s-injected, and Claude explains that gr8's proxy swaps in the real one only on requests to the right host. Last, a sandbox shell shows its own namespace on gr8s, and kubectl run starts a busybox Pod there that prints hello from a container.">
</p>

## Why gr8?

AI coding agents execute commands, install software, modify files and communicate with external services. Giving them unrestricted access to your machine means trusting every instruction they encounter, every dependency they install and every tool they invoke.

gr8 puts an independently enforced security boundary around the agent and its subprocesses.

| Threat | Protection |
|---|---|
| Data exfiltration after a prompt injection | Default-deny network policy |
| Connections to unauthorized IP addresses | Kernel-enforced network isolation |
| DNS-based data exfiltration | Policy-controlled synthetic DNS |
| Theft of API keys and OAuth tokens | Real credentials kept out of the sandbox |
| Unauthorized use of approved services | Program-specific network permissions |
| Access to SSH keys and personal files | Private home directory and Landlock |
| Persistent malicious Git hooks or IDE configuration | Protection of existing execution-sensitive files |
| Runaway builds and resource consumption | CPU and memory limits |
| Hidden network activity | DNS, connection and HTTP request auditing |

gr8 limits where data can go, not what an agent sends to the places you allow. An
agent that can reach an authorized service, such as a repository it can push to or
a model API, can still disclose what it can read through that service. Narrow each
service to the programs, paths and methods that need it, and hide what the agent
doesn't need to see.

## A sandbox that is also a Pod

gr8 does not enforce its controls on its own. It leans on
[gr8s](https://github.com/atgreen/gr8s), a Kubernetes-compatible cluster in one
binary, which gr8 installs and starts on your machine. Each `gr8` run asks
gr8s's node on this machine for a Pod, and the agent runs in that Pod.

The Pod is not a container in the usual sense. It has no image of yours, no copy
of your project and no separate root filesystem. The agent runs as ordinary
processes on your own filesystem, with your programs and libraries, and your
terminal, desktop and GPU. What makes it a Pod is everything around those
processes: its own network namespace and address, a cgroup, and Landlock rules
that limit what files it can see.

You never need to touch gr8s or `kubectl` to use gr8. But because the sandbox
is a Pod, it gets what the Kubernetes ecosystem already gives any workload,
instead of a second set of tools built just for agents:

- **Policy as objects.** What the agent can reach is a ClusterNetworkPolicy,
  enforced by gr8s's eBPF dataplane in the kernel. Review it in a pull request,
  apply it with `kubectl`, and select a command, a user or a single run by label.
- **Rules a user can't loosen.** gr8 writes a run's policies at Admin-tier
  priority 10, and gr8s refuses a gr8 user's policy at a lower number. An
  administrator's ClusterNetworkPolicy below 10 therefore holds whatever a run
  asks for. ResourceQuota, LimitRange and CEL admission policies work as they do
  on any cluster.
- **Credentials as Secrets.** Real tokens live in the cluster, encrypted at rest
  by default on a new install, and the sandbox holds only stand-ins; a client
  certificate or SSH key it never holds at all, as the proxy presents it, nor a
  signing key, which gr8s's agent signs its git commits with. A
  SecurityProfile can name any Secret, including one a secrets operator syncs
  from a vault, and gr8 never reads your machine for them.
- **A namespace for the agent.** Each run gets a namespace of its own, deleted
  when the run ends. The agent's `kubectl` can run Pods there, such as a
  database for its tests. They run as you, under the run's network limits and
  its share of CPU and memory, and the agent can reach nothing else on the
  cluster.
- **Telemetry where you already look.** Every DNS answer, connection verdict
  and HTTP request is a flow event, on the gr8s dashboard live or shipped as
  OpenTelemetry log records over OTLP to a Collector, Loki or your vendor.

[docs/gr8.md](docs/gr8.md) covers the rest: many users on one machine, running on
a gr8s cluster you already have, and the `kubectl` commands that work on a run.

### A whole cluster for a sandbox?

gr8s is one process, plus containerd, that idles at about 470 MB resident. That
cost is paid once per machine, not once per sandbox: gr8s keeps running between
runs, and a run of `gr8 true`, which starts a sandbox, runs nothing and removes
it, takes about 2 seconds.

<p align="center">
  <img src="docs/architecture.svg" width="100%" alt="On your Linux machine, the agent runs as native processes in a gr8 sandbox inside a Pod network namespace. Landlock limits its files to the project, a private home and read-only tools; cgroups limit CPU and memory. All its traffic meets eBPF policy in the kernel: lookups go to synthetic DNS, which answers only allowed names; connections to allowed names go to the egress proxy, which checks host, program and request and injects real credentials from a store outside the sandbox on the way to authorized services. Everything else is denied. gr8s holds the policy, credentials and flow telemetry.">
</p>

## Get started

gr8 runs on Linux 6.6 or later, with Landlock and TCX eBPF support.

Install gr8 and the gr8s it runs on, on an RPM- or DEB-based distribution:

```sh
curl -fsSL https://raw.githubusercontent.com/atgreen/gr8/main/install.sh | sh
```

The script installs the newest [release](https://github.com/atgreen/gr8/releases)'s
gr8 and gr8s packages for your machine, after checking them against the release's
`SHA256SUMS`, with rpm or dpkg, and then starts gr8s and saves your gr8
credential (`gr8 --setup`), so your first `gr8` run needs no password. Set
`GR8_VERSION=v0.1.1` to pick a release, or `GR8_NO_START=1` to install the packages
alone. It stops on a kernel without Landlock or older than 6.6, and on a machine
already running another Kubernetes, such as k3s.

Or download the packages for your architecture from the release yourself. Each
release carries the gr8s packages it needs.

Fedora and RPM-based distributions:

```sh
sudo dnf install ./gr8*.rpm
```

Debian and Ubuntu:

```sh
sudo apt install ./gr8*.deb
```

Then:

```sh
cd ~/my-project
gr8 claude
```

The first invocation initializes the local sandbox infrastructure, requesting administrative privileges if necessary. Subsequent runs need no manual infrastructure management.

When an agent needs access to a new hostname, gr8 lets you approve it once, approve it permanently, refuse it once or refuse it permanently.

## Everything you need. Nothing you didn't authorize.

### Networking enforced by the kernel

Every sandbox has its own network identity, backed by an eBPF dataplane.

Unlike application-level proxy configuration alone, network enforcement does not depend on the sandboxed program cooperating.

- Hostname-based, default-deny egress policies.
- Synthetic DNS that prevents unauthorized upstream lookups.
- Blocking of direct IP connections, IPv6 and unauthorized UDP traffic.
- Isolation from host services and the local network.
- Network authorization scoped to individual programs.
- Interactive approval of new destinations.
- Auditing independent of the sandboxed application.

No program needs proxy settings: synthetic DNS sends every connection to the egress proxy, so tools that know nothing of proxies work unchanged, and none can go around it.

### Give programs permissions, not just destinations

Allowing a hostname does not have to mean allowing every program to communicate with it. The kernel tells the node which program opened each connection, so gr8 needs no wrapper around the tool.

Here git may reach github.com and curl may not:

```console
$ cat ~/.config/gr8/policies/git-only.yaml
apiVersion: gr8.gr8s.io/v1alpha1
kind: Policy
metadata: {name: git-only}
spec:
  hosts: [github.com]
  egress:
    binaries:
    - hosts: [github.com]
      paths: [/usr/bin/git, /usr/libexec/git-core/*]
$ gr8 --policy git-only sh -c 'git ls-remote https://github.com/atgreen/gr8 HEAD; curl -sS https://github.com/atgreen/gr8'
edc5328625f3f3cbe09dea34a702d33f3682df63	HEAD
curl: (35) Recv failure: Connection reset by peer
gr8: the policy refused github.com to /usr/bin/curl: only /usr/bin/git, /usr/libexec/git-core/* may reach it
```

The same rule lets `gh` reach the GitHub API while the agent's other commands can't.

### Keep real credentials out of the sandbox

Keep managed secrets outside the sandbox.

```sh
gr8 --login claude
gr8 claude
```

Applications receive placeholder credentials. The trusted egress proxy substitutes the real credentials when an authorized request leaves the sandbox.

Credential use can be restricted by destination, HTTP method and request path. A placeholder sent to an unauthorized destination is rejected.

### Your development environment, protected

Use the compilers, interpreters, package managers and build tools already installed on your machine.

The sandbox has controlled access to your project, a private home directory, and read-only access to existing language environments. Host package caches are reused without allowing the sandbox to modify them.

Existing Git hooks, sensitive Git configuration, IDE settings and other files that could trigger execution outside the sandbox receive additional protection.

Hide project secrets when the agent doesn't need them:

```sh
gr8 --hide '.env*' claude
```

### See what your agents are doing

```sh
gr8 --history
gr8 --history-verify
```

Inspect previously executed commands, contacted destinations, policy violations and project modifications.

Live network telemetry includes DNS decisions, connection verdicts and inspected HTTP requests. Run history is hash-chained to help detect tampering.

### Watch it live

```sh
gr8 --dashboard
```

It runs `gr8s dashboard` with gr8's own kubeconfig; arguments after `--` go to it,
such as `gr8 --dashboard -- --port 9090 --no-launch`.

The gr8s dashboard draws each sandbox and every site it talks to as a live map.
Select a connection to see the policy rule that allowed it, or why it was
refused.
Nothing to install: the dashboard is part of gr8s. It reads the node's flow
events, which a gr8 user's grant includes; a grant from before it did is renewed
by `gr8 --setup`.

<p align="center">
  <img src="docs/dashboard.png" width="100%" alt="The gr8s dashboard's Network view for the gr8 namespace, laid out as a flow from the sandbox Pod to example.com, registry.npmjs.org, api.github.com and the world, with a dashed red line to pastebin.com marked 7 dropped. The selected connection's panel says the egress DNS gate refused the lookup of pastebin.com because no ClusterNetworkPolicy allows that name for this Pod, so nothing was sent to the site. Below the map, the flow table lists each DNS lookup, connection and HTTP request, such as GET /zen answered 200, and the program that made it.">
</p>

### Send it to your observability stack

gr8s ships every flow event as an OpenTelemetry log record when its server has
these in `/etc/gr8s/server.env`:

```sh
OTEL_LOGS_EXPORTER=otlp
OTEL_EXPORTER_OTLP_ENDPOINT=http://collector.example:4318
```

Each record carries the Pod, namespace and node, the verdict, its reason and the
policies that decided it, the addresses and ports, and for an HTTP request its
method, path and status.

### A sandbox that works with your desktop

Run graphical applications, development servers, GPU workloads and ordinary command-line tools.

```sh
gr8 --publish 5173 npm run dev
gr8 --cpu 2 --memory 4Gi claude
```

Wayland, audio and GPU access are available, and can be disabled individually when unnecessary.

Interactive sessions survive terminal disconnections and can be reattached.

## Examples

Allow an additional hostname for one invocation:

```sh
gr8 --allow '*.github.com' claude
```

Run an unfamiliar installation script inside a sandbox:

```sh
gr8 bash install.sh
```

Run an agent without desktop peripherals:

```sh
gr8 --no-display --no-audio --no-gpu claude
```

List running sessions, and come back to one:

```sh
gr8 --sessions
gr8 --attach gr8-claude-x7k2p
```

Work on another Kubernetes cluster from a sandboxed shell. `$GR8_KUBECONFIG`
names gr8's own cluster, so `$KUBECONFIG` stays kubectl's:

```sh
export KUBECONFIG=~/.kube/work.yaml
gr8 --env KUBECONFIG --ro ~/.kube/work.yaml --allow api.work.example.com bash
```

## How it works

gr8 combines several complementary Linux security mechanisms:

- **Landlock**: filesystem access restrictions.
- **Namespaces**: isolation of networking, processes and runtime resources.
- **eBPF**: programmable network enforcement and observability.
- **Synthetic DNS and an egress proxy**: hostname authorization, request inspection and credential injection.
- **Cgroups**: resource limits.

These are coordinated by [gr8s](https://github.com/atgreen/gr8s), a
Kubernetes-compatible runtime in one binary, which gr8 installs and starts for
you. Each run is a Pod on this machine's gr8s node, and each policy is an
ordinary Kubernetes-compatible object.

You never need to touch gr8s. If you want to, it is all there: `kubectl` works
against it, the gr8s dashboard shows every sandbox and its network flows, and
gr8 can also run commands on a gr8s cluster you already have.

See [docs/gr8.md](docs/gr8.md) for policies, profiles and every option.

## Development

```console
$ make test     # go vet and the Go tests
$ make gr8      # build/gr8
$ make packages VERSION=v0.1.0   # RPM and DEB in build/release (needs nfpm)
```

The sandbox runs gr8 itself with no dynamic loader, so gr8 must be statically
linked: `make gr8` builds it so, and a plain `go build` needs `CGO_ENABLED=0`.

`testdata/gr8-api-calls.json` and `testdata/gr8-pod.json` record every API call
gr8 makes and the Pod it asks for. The gr8s test suite checks its server rules
against them. After changing either, run `GR8_UPDATE_FIXTURES=1 go test ./...`
and copy the files to gr8s's `tests/fixtures/`.

The history before this repository was split out lives in
[atgreen/gr8s](https://github.com/atgreen/gr8s); commit messages link to its
pull requests.

## Creation and development

Anthony Green is the creator of gr8. He guides its architecture and development;
AI assistants generate code, tests, and documentation under his direction.
Automated tests help find defects, but do not establish correctness or security.

## License

Apache 2.0. See [LICENSE](LICENSE).

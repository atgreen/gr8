# gr8

[![CI](https://github.com/atgreen/gr8/actions/workflows/test.yml/badge.svg)](https://github.com/atgreen/gr8/actions/workflows/test.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Run AI agents on your machine. Keep control of what they can do.**

gr8 is a native Linux sandbox for coding agents and arbitrary commands, with eBPF-enforced networking, filesystem isolation, credential protection and reversible project changes.

```sh
gr8 claude
```

Keep your terminal, your tools, your source code, your desktop and your GPU. No VM, no images to build, no separate development environment.

Your agent runs locally. Its permissions are not yours.

<p align="center">
  <img src="docs/architecture.svg" width="640" alt="On your Linux machine, the gr8 sandbox runs Claude, Codex or any command natively under Landlock, namespaces and cgroups, with project files, existing tools and a private home. Its traffic passes synthetic DNS, eBPF policy and an egress proxy, run by gr8s, which holds trusted policy, credentials and telemetry. Authorized services are reached through the egress proxy; unauthorized endpoints are denied.">
</p>

## Why gr8?

AI coding agents execute commands, install software, modify files and communicate with external services. Giving them unrestricted access to your machine means trusting every instruction they encounter, every dependency they install and every tool they invoke.

gr8 puts an independently enforced security boundary around the agent and its subprocesses.

| Threat | Protection |
|---|---|
| Prompt injection leading to data theft | Default-deny network policy |
| Connections to unauthorized IP addresses | Kernel-enforced network isolation |
| DNS-based data exfiltration | Policy-controlled synthetic DNS |
| Stolen API keys and OAuth tokens | Credentials held outside the sandbox |
| Unauthorized use of approved services | Program-specific network permissions |
| Access to SSH keys and personal files | Private home directory and Landlock |
| Persistent malicious Git hooks or IDE configuration | Protection of existing execution-sensitive files |
| Destructive project changes | Snapshots, undo and redo |
| Runaway builds and resource consumption | CPU and memory limits |
| Hidden network activity | DNS, connection and HTTP request auditing |

## Get started

gr8 runs on Linux 6.6 or later, with Landlock and TCX eBPF support.

Download the packages from the [gr8 releases](https://github.com/atgreen/gr8/releases) and [gr8s releases](https://github.com/atgreen/gr8s/releases).

Fedora and RPM-based distributions:

```sh
sudo dnf install ./gr8-*.rpm ./gr8s-*.rpm
```

Debian and Ubuntu:

```sh
sudo apt install ./gr8_*.deb ./gr8s_*.deb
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

An agent cannot bypass its network policy simply by ignoring proxy environment variables or using a different networking library.

### Give programs permissions, not just destinations

Allowing a hostname does not have to mean allowing every program to communicate with it.

For example, authorize the GitHub CLI to access the GitHub API without granting the same permission to arbitrary commands launched by the agent.

### Credentials the agent cannot steal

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

### Undo what went wrong

Each run lists the files it changed. Reverse them when necessary:

```sh
gr8 --undo
gr8 --redo
```

Snapshots are stored outside the sandbox. Undo works without requiring the sandbox infrastructure to be running.

### See what your agents are doing

```sh
gr8 --history
gr8 --history-verify
```

Inspect previously executed commands, contacted destinations, policy violations and project modifications.

Live network telemetry includes DNS decisions, connection verdicts and inspected HTTP requests. Run history is hash-chained to help detect tampering.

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
- **Project snapshots**: recovery from unwanted changes.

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

`testdata/gr8-api-calls.json` and `testdata/gr8-pod.json` record every API call
gr8 makes and the Pod it asks for. The gr8s test suite checks its server rules
against them. After changing either, run `GR8_UPDATE_FIXTURES=1 go test ./...`
and copy the files to gr8s's `tests/fixtures/`.

The history before this repository was split out lives in
[atgreen/gr8s](https://github.com/atgreen/gr8s); commit messages link to its
pull requests.

## License

Apache 2.0. See [LICENSE](LICENSE).

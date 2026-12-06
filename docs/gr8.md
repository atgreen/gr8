<!--
SPDX-FileCopyrightText: 2026 Anthony Green
SPDX-License-Identifier: Apache-2.0
-->
# gr8: run a command in a sandbox

`gr8 COMMAND` runs a command as if you had run it yourself, but inside a
sandboxed Pod on your machine's gr8s node. The command has your terminal, the
directory you started it in, and the system's programs and libraries. It can write
only that directory and what you grant, and it reaches the
network only through the node egress proxy, which allows just the hostnames a
policy names. Real credentials stay in the cluster. The command holds stand-ins,
and the proxy swaps in the real value only for the host the credential belongs
to.

gr8 is built for AI coding agents such as Claude Code, but it works for any
command-line program.

```console
$ gr8 --allow example.com curl -s -o /dev/null -w '%{http_code}\n' https://example.com
200
$ gr8 curl -s https://example.com; echo "exit $?"
exit 6
```

The second run fails because no policy allows `example.com`: curl's exit code 6
means "could not resolve host".

## Requirements

- A gr8s node running on this host (`gr8s serve`, or `gr8s agent` joined to a
  cluster). gr8 runs the Pod on the node whose address belongs to this machine;
  `--node` names another.
- A kubeconfig that can create Pods in the `gr8` namespace. `--allow` also needs
  permission to create ClusterNetworkPolicies, and `gr8 --login` needs permission
  to create Secrets and SecurityProfiles.
- Linux 6.6 or later: gr8s's dataplane needs TCX eBPF (6.6), and gr8 needs
  Landlock (5.13). gr8 refuses to run a command unconfined on a kernel without
  Landlock.

The RPM and DEB packages install `/usr/bin/gr8` and depend on the gr8s
package. From a source tree, `make gr8` builds `build/gr8`.

## Setting up

On a machine with the package installed, run gr8:

```console
$ gr8 claude
gr8: making this machine a gr8s node: sudo systemctl enable --now gr8s-server
[sudo] password for you:
gr8: waiting for gr8s to be ready to run sandboxes
gr8: ready; your kubeconfig is /home/you/.config/gr8/kubeconfig
```

When gr8 finds no kubeconfig at all (none named, no `$GR8_KUBECONFIG`,
`$KUBECONFIG` or `~/.kube/config`), it asks `gr8s-server` for one over `/run/gr8s/gr8.sock`. The
server knows who you are from the kernel (`SO_PEERCRED`), not from anything you
send, and for you it:

- makes your own namespace, `gr8-YOU`, where your runs, logins and their Secrets
  live, out of other users' reach;
- grants you, as the user `gr8:YOU`, what gr8 needs and no more: Pods, their
  exec and port-forward, Secrets, SecurityProfiles and the node's flow events in
  `gr8-YOU`; reading Nodes and your namespace; and the SandboxProfiles and
  ClusterNetworkPolicies gr8 creates for a run;
- answers with your kubeconfig, a client certificate for `gr8:YOU` with `gr8-YOU`
  as its namespace, which gr8 saves to `~/.config/gr8/kubeconfig`.

That needs no sudo. When `gr8s-server` isn't running yet, gr8 makes this machine a
node, without asking: installing gr8 asked for that. It runs
`sudo systemctl enable --now gr8s-server` (with `sudo -n` when there's no terminal to
type a password at), unless the machine is a node already. It reads that, without
privilege, before changing anything:

- `gr8s-server` starting: gr8 waits for it.
- `gr8s-agent` enabled or running, so the machine is a node of another cluster:
  gr8 stops and says to get a kubeconfig from that cluster's administrator.
- Another Kubernetes API on port 6443 (k3s, kind, a kubelet): gr8 starts no cluster
  beside it, and says to pass that cluster's kubeconfig.
`gr8 --setup` does all of this without asking, and then runs the command if you
name one; running it again renews the grant and the file.

Every local user may ask, except root, system accounts and `nobody`: only UIDs 1000
to 60000, the range `login.defs` gives people. To give
gr8 to one group's members only, run the server with `--gr8-users GROUP` (in
`/etc/gr8s/server.env`); `--gr8-socket ""` turns the socket off.

gr8 runs in the kubeconfig's namespace when it is a gr8 one (`gr8` or `gr8-*`),
and otherwise in `gr8`, so an administrator's kubeconfig behaves as before. It
reads `--kubeconfig`, then `$GR8_KUBECONFIG`, then `~/.config/gr8/kubeconfig`, and
only then `$KUBECONFIG` and `~/.kube/config`, so an existing kubectl setup is left
as it is. `$KUBECONFIG` can point at another cluster, for kubectl, while gr8 runs
on this one; set `$GR8_KUBECONFIG` when gr8's own cluster is not the one setup
wrote.

**What keeps users apart.** Setup records on `gr8-YOU` who owns it: your
identity, UID and groups (`gr8s.io/gr8-owner`, `gr8s.io/gr8-uid`,
`gr8s.io/gr8-gids`). gr8's namespaces have to admit privileged Pods, since gr8
mounts the host's `/`, so the server holds every Pod in one to what makes that
safe: it must run as the owner's UID and within their groups, may not escalate
privilege (so no setuid program under `/` runs as root), drops all capabilities,
and uses no host network, PID or IPC namespace, host port, other sysctl, SELinux
options or RuntimeClass. With `/` mounted, such a Pod can do what you can do on
the host, and no more. A user `gr8:NAME` may make a ClusterNetworkPolicy or
SandboxProfile only for the Pods of a namespace of their own, named by
`kubernetes.io/metadata.name`, so one user can't widen another's runs. Setup itself
needs no sudo.

A machine that runs only `gr8s-agent` has no `gr8s-server` to ask; its cluster's
administrator issues a kubeconfig (`gr8s kubeconfig --user NAME`).

## Running a command

```text
gr8 [flags] COMMAND [ARG...]
```

| Flag | Meaning |
|---|---|
| `--allow HOSTNAME` | Let this run reach HOSTNAME. Repeatable; `*.example.com` matches subdomains. |
| `--hide PATH` | Show the command PATH empty and read-only: a file, a directory, or a pattern such as `.env*` or `*.pem`, which without a slash matches at any depth. Repeatable; a policy's `hide` list adds to it. |
| `--publish PORT` | Serve the sandbox's PORT on this machine's `127.0.0.1` while the run lasts; `HOST:SANDBOX` picks another host port. Repeatable. |
| `--ro PATH` | Also allow reading PATH. Repeatable. |
| `--rw PATH` | Also allow writing PATH. Repeatable. |
| `--env NAME` | Pass environment variable NAME through. Repeatable. |
| `--namespace NAME` | Namespace for the Pod (default: the kubeconfig's when it is `gr8` or `gr8-*`, else `gr8`). |
| `--node NAME` | Node to run on (default: the one with this host's address). |
| `--no-cluster` | Don't give the run a namespace of its own on gr8s. |
| `--share-home` | Run even from your home directory or above it, letting the command write your real home; gr8's policies, `~/.ssh` and shell startup files stay read-only. |
| `--kubeconfig FILE` | Kubeconfig (default: `$GR8_KUBECONFIG`, then `~/.config/gr8/kubeconfig`, then `$KUBECONFIG`, then `~/.kube/config`). |
| `--setup` | Get your gr8 credential from this machine's gr8s node, starting it with sudo if it isn't running (see Setting up), then run COMMAND if given. |
| `--keep` | Keep the Pod, and any `--allow` policy, after the command exits. |
| `--policy NAME\|FILE` | Use this policy instead of the command's own. |
| `--login NAME` | Move a tool's login into the cluster (see Logins). |
| `--logout NAME` | Remove a stored login. |
| `--logins` | List the logins gr8 knows, and which are stored. |
| `--cpu N` | The command's CPUs, request and limit (`4`, `500m`). |
| `--memory N` | The command's memory, request and limit (`8Gi`). |
| `--no-display` | Withhold the Wayland display. |
| `--no-audio` | Withhold audio, and with it the microphone. |
| `--no-gpu` | Withhold the GPU. |
| `-v` | Report the Pod and policy gr8 creates. |

gr8 exits with the command's own exit status. Status 126 means gr8 could not
run the command at all, for example because the sandbox did not start; 127 means the
command was not found.

Each run's Pod is named `gr8-COMMAND-SUFFIX`. It is labelled
`gr8s.io/gr8-command` with the command's name, `gr8s.io/gr8-user` with your
user name, and `gr8s.io/gr8-run` with the Pod's own name, so a policy can
select a command, a user, or a single run. The command starts only once the
node enforces the Pod's network policy (its `gr8s.io/NetworkReady` readiness
gate), so its first connection is already under policy.

## When the connection breaks

At a terminal, the command runs in a session its Pod keeps, on a terminal of the
Pod's own, and gr8 attaches to it. When the connection breaks, as when a laptop
sleeps or the network drops, the command goes on; gr8 says on the bottom row that
it is reconnecting, waits for the Pod, and attaches again, and a full-screen program
such as Claude Code draws itself again, what you had typed still there.

- **Ctrl-C while reconnecting**, or gr8's terminal closing, leaves the command
  running: `gr8 --attach POD` comes back to it from any terminal, and `gr8
  --sessions` lists your runs.
- **A sleeping machine's Pod waits for it.** gr8 Pods tolerate their node being
  not-ready or unreachable for as long as it is, rather than being evicted after
  five minutes, as other Pods are.
- **Nothing is left behind.** The run's Pod, policies and credentials go when the
  command ends, however you were attached. A delete the cluster can't take yet, as
  just after waking, is tried again for a minute, and the next run removes any of
  yours whose command ended with no one there. A session whose command ended is kept
  for an hour for its status to be collected.

Without a terminal, as in a script, the command runs on the exec stream as before,
and ends with it.

## What an agent is told

An agent that doesn't know it's sandboxed treats a refused host as a network
fault: it retries, tries mirrors, or looks for another way round. So gr8 tells the
agents it knows how to tell: which hosts it can reach and what to tell you when one
is refused (answer gr8's prompt, or `gr8 --allow HOST`); which files are read-only
and why; that its tokens may be stand-ins; and that a server it starts needs
`--publish`. Claude Code, Pi, Auggie and Droid (and `droid exec`) are told with
`--append-system-prompt`, Codex with `developer_instructions`, and Goose with
`--system` in a session or a run (`goose` alone runs `goose session`). A command that
already passes its own keeps it. The other agents gr8 knows (Gemini CLI, Copilot
CLI, Amp, Cursor Agent, Cline, OpenCode, Kilo Code and Aider) have no such flag and
aren't told yet.

## What the command sees

The command runs as you, with your user ID and groups, but in its own view of
the host:

- **Files.** Landlock allows reading the system's paths (`/usr`, `/bin`, `/lib`,
  `/etc`, `/opt`, and the like) and whatever is granted; writing the working
  directory, `/tmp`, `/var/tmp` and what `--rw` names; and nothing else, so other
  users' homes, `/var` and `/srv` are out of reach. `/proc`, `/dev` and `/sys` are
  the Pod's own, so it can't see your other processes. `/run` and `/tmp` are
  fresh: your host's sockets, such as your SSH agent, are not there, only the
  display and audio sockets the sandbox is given (see below).
- **Files that run code later.** Some files in a writable directory run programs
  later, on the host, outside any sandbox: git's hooks and config (`core.hooksPath`,
  filters and `fsmonitor` name programs), husky's hooks, `.vscode` and `.idea`,
  direnv's `.envrc`, the coding agents' configuration that starts MCP servers,
  hooks, plugins or commands, or widens what an agent may do unasked (`.mcp.json`,
  `.claude/settings.json` and `settings.local.json`, and their like for each agent
  below), and gr8's own
  `.gr8` policies, whose scripts run on the host. The command can read these but not
  change them, in the working directory and in each writable grant, including a
  worktree's shared git directory and each submodule's repository under
  `.git/modules`; `.git` and `.claude` can't be moved aside either, and a `.git`
  that is a file, as in a worktree or submodule, is read-only too. So git
  commits, branches and checkouts work, but `git remote add` and `git push -u`,
  which write `.git/config`, fail. The same holds for an agent's own configuration
  in your home, inside the state it may write: `claude` gets `~/.claude` to keep its
  state, but not `~/.claude/settings.json`, `settings.local.json` or `plugins`, whose
  hooks run when you next start it outside gr8; `codex` gets `~/.codex`, but not its
  `config.toml` and profiles (`*.config.toml`), `hooks.json`, `.env`, `rules` or
  `packages`, where its standalone installer keeps the `codex` you run. In the
  working directory, `.codex/config.toml`, `hooks.json` and `rules` are read-only
  too. (`~/.claude.json` can name MCP
  servers as well, but Claude Code rewrites it every run, so it stays writable.)
  The other agents gr8 knows get their own state, and what in it runs code later
  is read-only, in your home and in the project:

  | Command | Writable state | Read-only configuration |
  |---|---|---|
  | `opencode` | `~/.local/share/opencode`, `~/.config/opencode`, `~/.cache/opencode`, `~/.local/state/opencode`, `~/.opencode` | `opencode.json(c)`, `config.json`, and `plugin(s)`, `command(s)`, `agent(s)` in its config directories and `.opencode` |
  | `kilo`, `kilocode` | `~/.local/share/kilo`, `~/.local/share/kilo-uts`, `~/.config/kilo`, `~/.cache/kilo`, `~/.local/state/kilo`, `~/.kilo` | as OpenCode's, `kilo.json(c)`, `.kilo/mcp.json`, `.kilocode`, `.kilocodemodes` |
  | `gemini` | `~/.gemini` | `settings.json`, `.env`, `commands`, `extensions`, `policies`, `trustedFolders.json` |
  | `copilot` | `~/.copilot`, `~/.cache/copilot` | `settings.json`, `mcp-config*`, `lsp-config*`, `permissions-config*`, `hooks`, `extensions`, `installed-plugins`; `.github/copilot/settings*.json`, `.github/hooks`, `.github/mcp.json`, `.github/lsp.json` |
  | `amp` | `~/.config/amp`, `~/.local/share/amp`, `~/.cache/amp`, `~/.amp` | `settings.json`, `plugins`, `tools`; `.amp/settings.json`, `.amp/plugins` |
  | `cursor-agent`, `agent` | `~/.cursor`, `~/.config/cursor`, `~/.local/share/cursor-agent` | `cli-config.json` (`cli.json` in a project), `mcp.json`, `sandbox.json`, `hooks.json`, `commands`, `plugins` |
  | `cline` | `~/.cline` | `hooks`, `plugins`, `data/settings/cline_mcp_settings.json`; `.clinerules/hooks` |
  | `goose` | `~/.config/goose`, `~/.local/share/goose`, `~/.local/state/goose` | `config.yaml`, `permission.yaml`, `settings.json`, `recipes`; `.goose/recipes`, `.agents/plugins` |
  | `pi` | `~/.pi` | `agent/settings.json`, `mcp.json`, `extensions`, `tools`, `trust.json`; `.pi/settings.json`, `mcp.json`, `extensions` |
  | `auggie` | `~/.augment` | `settings.json`, `commands`, `plugins`, `extensions`; `.augment/settings.local.json`, `daemon-config*.json` |
  | `droid` | `~/.factory` | `settings.json`, `settings.local.json`, `hooks.json`, `mcp.json`, `hooks`, `commands`, `droids`, `automations`, `worktree-setups` |
  | `aider` | `~/.aider` (reads `~/.aider.conf.yml`) | `.aider/oauth-keys.env`; `.aider.conf.yml`, whose `lint-cmd` and `test-cmd` run commands |
  Only a file that exists can be kept read-only: one the command makes is named when
  the run ends, to check before you trust it.
- **Hidden files.** A file the command can read can end up in what it sends to an
  allowed host, the model's API included: a project's `.env` is the usual one.
  `--hide .env`, or `hide: [".env*", "*.pem", secrets/]` in its policy file, shows
  each match empty and read-only, and gr8 says what it hides. A pattern without a
  slash matches a name at any depth, outside `.git` and `node_modules`; files made
  after the command starts aren't covered. Hiding a `.env` a dev server needs stops
  it from starting, so this is for what the command doesn't need.
- **Git worktrees.** Started in a git worktree, the command may also write the
  repository's shared git directory, where commits and refs go, and its `.beads`
  database, beside the main checkout. Neither is under the worktree, and without
  them git couldn't commit and `bd` would start an empty database in the worktree.
  A submodule's repository, under the superproject's `.git/modules`, is granted the
  same way. Since a command can write a `.git` file, gr8 grants what one names only
  when it is that worktree's repository: one that links back to it, as git's
  worktrees do, or whose `core.worktree` is it, as a submodule's is. It never
  grants your home or a directory above it.
- **Home.** `$HOME` is private: a fresh, writable tmpfs, discarded when the
  command exits. It holds what `--ro`, `--rw` and the command's SandboxProfile
  grant; git's configuration (`~/.gitconfig`, `~/.gitignore_global`,
  `~/.config/git`); and, read-only, the language runtimes people install in home,
  so the command can build and run its project: `~/.local/bin`, `~/.local/lib`,
  `~/.cargo/bin`, `~/.rustup`, `~/.nvm`, `~/.fnm`, `~/.volta`, `~/.bun`, `~/.deno`,
  pnpm's, `~/.pyenv`, uv's Pythons and tools, pipx's, `~/.conda`, `~/go/bin`,
  `~/sdk` and Nix's profile links. Credentials kept beside them aren't among them
  (`~/.cargo/credentials.toml`, `~/.npmrc`, `~/.pypirc`, uv's). Caches start from
  yours: `~/.npm`, `~/.cargo/registry` and `git`, `~/go/pkg/mod`,
  `~/.cache/go-build`, `pip`, `uv` and `yarn`, pnpm's store, `~/.m2/repository` and
  `~/.gradle/caches` are each an overlay with your cache below, read-only, and a
  tmpfs above. A build reuses what you already downloaded, even offline, and what it
  adds goes when it exits, so your cache is never written. A granted file the command saves
  is copied back when it exits. Anything else it saves there, such as a tool's
  settings, goes when it exits, so gr8 says what went and how to keep it:

  ```console
  gr8: gh saved files in its private home, which went with it:
  gr8:   ~/.config/gh (2 files)
  gr8: to keep one next time, make it and grant it: mkdir -p ~/.config/gh; gr8 --rw ~/.config/gh gh
  ```

  Caches it can fetch again (`~/.cache`, `~/.npm`, `~/.cargo/registry` and the
  like) aren't reported. A command installed in your home, such as Claude Code's installer puts
  at `~/.local/bin/claude`, is found: gr8 grants it, read-only, the directory it
  is in and the one its link points to. gr8 won't start in `$HOME` itself, or in
  a directory holding it, since the command could write all of your home: run it
  in a project directory. `--share-home` allows it anyway; the command then gets no
  private home, but `~/.config/gr8`, `~/.ssh`, `~/.gnupg`, the shells' startup
  files, `~/.config/systemd/user` and `~/.config/autostart` stay read-only.
- **Environment.** `TERM`, `COLORTERM`, `LANG`, `LANGUAGE`, `LC_*`, `TZ`, `PATH`,
  `HOME`, `USER`, `LOGNAME`, `SHELL`, `EDITOR`, `VISUAL`, `PAGER` and `NO_COLOR`
  pass through. Anything else, such as `SSH_AUTH_SOCK`, `*_TOKEN` or `AWS_*`,
  passes only when named with `--env`; the profile can add stand-ins.

## What each run did

gr8 keeps a record of each run in `~/.local/state/gr8/history.jsonl`, which the
sandbox can't reach: the command, where and when it ran, its exit status, and the
hosts it reached and was refused.

```console
$ gr8 --history
2026-11-29 03:31  curl -s -o /dev/null https://example.com        exit 0, 3s
    in /home/you/project
    reached example.com (1)
2026-11-29 03:32  curl -s https://pypi.org                           exit 6, 2s
    in /home/you/project
    refused pypi.org (1)
$ gr8 --history-verify
gr8: the history's 2 runs are as gr8 wrote them
```

Each record holds the SHA-256 of the line before it, so a record changed or taken
out breaks the chain, and `--history-verify` says where. Neither needs the cluster.

## Dev servers

A server the command starts listens inside its sandbox. `--publish` serves its port
on this machine's loopback, for as long as the run lasts:

```console
$ gr8 --publish 5173 npm run dev
gr8: http://127.0.0.1:5173 reaches the sandbox's port 5173
```

`--publish 8080:3000` serves the sandbox's port 3000 at `127.0.0.1:8080`. Only
`127.0.0.1` is bound, so other machines can't reach the server. The connections go
through the API server's `pods/portforward`, which a gr8 user's grant includes; a
grant from before it did is renewed by `gr8 --setup`.
## The run's own namespace

Each run gets a namespace of its own on gr8s, `run-POD`, where the command's
`kubectl` can run Pods for its own purposes: a database for its tests, a service
to try. gr8s makes it when the run's Pod appears and deletes it, with everything
in it, when the Pod goes. `--no-cluster` turns it off for a run.

Inside the sandbox, `KUBECONFIG` names a kubeconfig gr8 writes for the run. It
points at `https://kubernetes.gr8s.internal`, a name the node's egress proxy
relays to the API server, and holds a stand-in token: the proxy writes the real
one, the run's own ServiceAccount token, over it, so the sandbox never holds it.
Pass `--env KUBECONFIG` to give the command your own instead.

What the namespace allows:

- **Only its own contents.** The run's `agent` account may manage Pods,
  Services, ConfigMaps, Secrets, PersistentVolumeClaims, Deployments,
  StatefulSets, ReplicaSets, DaemonSets, Jobs and CronJobs there, read their logs
  and events, and exec, attach and port-forward. It can't see your own namespace
  or anything cluster-wide. You are bound the same Role, so `kubectl -n run-POD`
  shows what the agent made.
- **Pods that run as you.** The namespace has your UID and groups and Pod
  Security `restricted`. A Pod that sets nothing runs as you, non-root, with no
  capabilities and no privilege escalation; one that asks for more is refused.
- **The run's network, no more.** Its Pods may reach each other and the hosts
  the run's policy allows, and nothing else: not the API server, not the node,
  not the LAN. The sandbox may reach them as
  `SERVICE.run-POD.svc.cluster.local`.
- **The run's share.** A quota holds the namespace's Pods to the run's own CPU
  and memory limits, and to 32 Pods; a Pod that names no resources gets
  defaults of 100m CPU and 128Mi requested, 500m and 512Mi at most.

## CPU and memory

The command runs in its Pod's cgroup, under the same enforcement as any Pod. By
default it requests 1 CPU and 1Gi and may use up to half the node's CPU and memory:
a runaway build or a hungry agent can't take the whole machine, and the Pod is
Burstable, so the kernel and the kubelet weigh what it asked for before choosing it
under memory pressure. `--cpu` and `--memory` give it exactly that much, as both
request and limit.

## The desktop

gr8 is for desktop work, so a command gets your session's display, audio and GPU
unless you say otherwise:

- **Display.** Your Wayland socket, at the same path in the sandbox's own
  `/run/user/UID` (`WAYLAND_DISPLAY` and `XDG_RUNTIME_DIR` set), so `gr8 firefox`
  opens a window. Never X11.
- **Audio.** PipeWire's `pipewire-0` and PulseAudio's `pulse/native` (`PULSE_SERVER`
  set). An audio socket also lets the command record from the microphone;
  `--no-audio` refuses both.
- **GPU.** The node's render nodes (`/dev/dri/renderD*`), and the proprietary
  NVIDIA driver's `/dev/nvidia*` when it is installed, through a device plugin
  built into the gr8s agent that offers them as the shared resource `gr8s.io/dri`.
  The display nodes (`card*`) are not handed out.

The sandbox's runtime directory is its own and writable, so apps that keep state
there (dconf, for one) work. A browser trusts the egress proxy too: gr8 adds its
CA to the system bundles and, for NSS (Firefox, Chrome), to p11-kit's anchors.

## What the command can reach

A gr8 sandbox is confined, whatever its policies say:

- **DNS is synthetic.** A name a policy allows is answered with an address from
  `198.18.0.0/15` that stands for that name. Any other name is refused. The
  cluster's own names (`*.cluster.local`) resolve as usual.
- **Everything else is denied.** Connections by IP address, IPv6, UDP other than
  DNS, and connections to the API server or the node itself are all refused by a
  built-in last rule, `gr8-sandbox`.
- **Allowed names go through the proxy.** The node egress proxy checks each
  connection against the name its address stands for. A TLS client that names
  another host in its SNI is refused.

To allow names, either pass `--allow` for one run, or write a
ClusterNetworkPolicy for a command. `--allow` creates a policy that selects only
this run's Pod and deletes it when the Pod goes. A standing policy looks like
this:

```yaml
apiVersion: policy.networking.k8s.io/v1alpha2
kind: ClusterNetworkPolicy
metadata: {name: claude-egress}
spec:
  tier: Admin
  priority: 10
  subject:
    pods:
      namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: gr8}}
      podSelector: {matchLabels: {gr8s.io/gr8-command: claude}}
  egress:
  - action: Accept
    to:
    - domainNames: [api.anthropic.com, platform.claude.com, "*.githubusercontent.com"]
```

A sandbox needs no Deny rule: its built-in last rule denies everything no policy
accepts.

## When the policy refuses a host

At a terminal, gr8 asks you as it happens:

```console
gr8: claude wants pypi.org, which its policy doesn't allow. Allow [o]nce, [a]lways, [n]o, [d]eny always?
```

The node answers the command's lookup of a name its policy refuses with an address
that stands for the name, without looking the name up, so it leaves the node only if
you allow it. It holds the command's connection to that address while gr8 asks, for up
to a minute. The command's output waits while the question is on screen, and a
full-screen program draws itself again after.

- **o** allows the host for this run: gr8 adds it to the run's own
  ClusterNetworkPolicy, and the held connection goes through.
- **a** does that and adds it to the command's policy file, as below, so later runs
  are allowed it too.
- **n**, or no answer within 50 seconds, refuses it: gr8 labels the run's Pod
  `gr8s.io/refuse-<digest of the host>`, and the node closes the connection.
- **d** refuses it and adds it to the policy file's `refuse` list, so gr8 doesn't
  ask about it again, at a terminal or at the end of a run. It is refused as before;
  `refuse` takes `*.example.com` for subdomains too. Claude Code, for one, asks for
  `raw.githubusercontent.com` at every start and runs without it.

gr8 asks once per host per run. Without a terminal it doesn't ask, and policy refuses
at once.

When the command exits, gr8 lists what the policy refused that you weren't asked
about, from the node's flow events for the run:

```console
gr8: the sandbox's policy refused:
gr8:   files.pythonhosted.org (3 times)
gr8: Allow them from now on, in /home/you/.config/gr8/policies/pip.yaml? [y/N]
```

Yes adds them to the policy the run used, keeping its comments, or makes
`~/.config/gr8/policies/COMMAND.yaml` when it had none. A working-directory policy
you change this way counts as approved as changed. Without a terminal, gr8 says where
to add them instead.

## Seeing every request

The proxy terminates a sandbox's TLS for every allowed host. It presents a
certificate from the cluster's egress CA, which the sandbox trusts: gr8 adds the
CA to the sandbox's system trust bundle and sets `SSL_CERT_FILE`,
`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` and `GIT_SSL_CAINFO`. It then opens
its own verified TLS connection to the real server and relays HTTP/1.1 request by
request.

Every decision is a flow event:

- each DNS name answered or refused;
- each connection admitted or refused, with the rule that decided it;
- each request: method, host, path (without its query string), status, and the
  rule that injected a credential, never the credential itself.

Watch them with `gr8s doctor observe --namespace gr8`, in the dashboard's
Network view, or through OTLP flow logs:

```text
12:01:44.012 gr8s-local: gr8/gr8-curl-x8ms -> DNS github.com REFUSED by policy
12:01:44.019 gr8s-local: gr8/gr8-curl-x8ms -> GET example.com/some/path 404
```

The command's SandboxProfile controls this (see below). `tls: Passthrough`
relays TLS undecrypted, and `passthroughHosts` does so for named hosts only.
Use it for clients that pin certificates or speak only HTTP/2. The proxy offers
the client HTTP/1.1, and most clients fall back to it.

## Credentials

The command never holds a real credential. Each real credential lives in a
Secret. A SecurityProfile binds it to hosts and Pods.

A policy file's credential gets its own stand-in for each run, `gr8_` and 32 hex
digits in KeyFence's shape (`gr8_3f9c…`; a real KeyFence `kf_` token passes through
untouched), which gr8 records on its Secret (annotation
`gr8s.io/stand-in`) and puts in the variable `env` names. The proxy swaps the real
value in only where a request carries that stand-in. It looks in any header and
inside `Authorization: Basic`, so `token X`, `Bearer X` and git's
`user:token` all work, in the form the client wrote. A request without the stand-in
gets nothing, so one Pod can hold several credentials for the same host. `prefix`
starts the stand-in for a client that checks a token's shape (`prefix: gho_`).
`paths` (prefixes, or `=PATH` for one exact path) and `methods` narrow where the
credential goes beyond its `hosts`; a stand-in sent anywhere else is refused with
why. git over HTTPS reaches `github.com/OWNER/REPO.git/...`, so a credential for
git and the API lists both kinds of path.

A stand-in lasts as long as its run: the Secret it is recorded on is deleted when
the run ends, and the proxy swaps it only in requests from the run's own Pod. `ttl`
ends it sooner (`ttl: 30m`); gr8 records the time on the Secret (annotation
`gr8s.io/stand-in-expires`), and past it a request carrying the stand-in is refused.
These stand-ins need a gr8s that knows the `gr8_` form (podster-wv1w.30); an older one
overwrites the credential's `header` on every matching request instead.

A credential of `kind: clientCertificate` is a client certificate the proxy presents
on the TLS handshake with its `hosts`, for a server that wants mutual TLS:

```yaml
credentials:
- kind: clientCertificate
  from: file:~/.config/acme/client.crt   # the PEM chain, and the key too if keyFrom is left out
  keyFrom: file:~/.config/acme/client.key
  hosts: [mtls.acme.example]
```

gr8 stores it as a `kubernetes.io/tls` Secret for the run, and the sandbox holds
nothing for it, so it takes no `env`, `prefix`, `ttl`, `paths` or `methods`: a
certificate covers the whole connection. Keep the files outside the project, where the
sandbox can't read them.

A credential of `kind: sshKey` is an SSH key the proxy's bastion logs in with, so
git over SSH works without the sandbox seeing the key:

```yaml
credentials:
- kind: sshKey
  from: file:~/.ssh/id_ed25519
  hosts: [github.com]
  user: git                               # who to log in as; the sandbox's ssh user when left out
  # knownHostsFrom: file:~/.ssh/known_hosts (the default)
  # ports: [22] (the default); ssh.github.com also answers on [443]
```

A run's `ssh github.com COMMAND`, as git runs, reaches the egress proxy, which hands it
to the bastion. The bastion answers as github.com with a host certificate the egress CA
signs; gr8 adds the CA as an `@cert-authority` to the sandbox's ssh, through a
`00-gr8.conf` in its `/etc/ssh/ssh_config.d`. It logs in to github.com with the key
only once github.com's key matches one in your `known_hosts`, so add it there first
(`ssh-keyscan github.com >> ~/.ssh/known_hosts`). Only commands are bridged, not an
interactive shell, and a key protected by a passphrase can't be used. On a port other
than 22, the host's entry in `known_hosts` is `[host]:port`, as
`ssh-keyscan -p 443 ssh.github.com` writes it. A connection on a port the credential
doesn't list is relayed as is, without the key.

A credential of `kind: signingKey` is a key the sandbox's git signs its commits with,
without the sandbox seeing it:

```yaml
credentials:
- kind: signingKey
  from: file:~/.ssh/gr8_signing           # unencrypted; make one with ssh-keygen -t ed25519
  # namespaces: [git] (the default): what it may sign
```

gr8s's node keeps the key and answers `/run/gr8s/ssh-agent.sock`, which gr8 binds into
the sandbox as its `SSH_AUTH_SOCK`. It knows which run is asking from the kernel, not
from anything the run says, and signs only git's signatures (SSHSIG in the credential's
namespaces): it won't log in anywhere or sign anything else. gr8 points the sandbox's
git at it with `gpg.format=ssh`, `user.signingkey` and `commit.gpgsign=true`, set in the
environment, so they outrank your own git config there and nowhere else. Each signature
is a flow event of type `signature`, naming the key and the hash of what it signed.

Use a key of its own rather than yours, and add its `.pub` to GitHub as a signing key:
the sandbox's commits then show as verified, and stay distinguishable from the ones you
sign. A policy has one signing key, and it takes no `hosts` or anything else.

A Secret without a recorded stand-in, such as a login's or one a SecurityProfile you
wrote names, works by rule instead: the proxy overwrites the named header on every
matching request with the real value.

### Logins

A tool that keeps an OAuth login in a file, as Claude Code does, can hand it to the
cluster:

```console
$ gr8 --login claude
gr8: claude's login is in the cluster; sandboxed runs of it hold stand-in tokens
$ gr8 claude
$ gr8 --logins                  # which logins gr8 knows, and which are stored
$ gr8 --logout claude           # remove it from the cluster
```

You don't have to do this first. When you run a command whose login gr8 knows, the
host holds it and the cluster doesn't, gr8 asks on the terminal:

```console
$ gr8 claude
gr8: claude's login is on this machine but not in the cluster, so the sandbox can't use it. Move it there, so the sandbox holds only stand-ins? [Y/n]
```

Yes does what `gr8 --login claude` does, then runs the command. No is remembered
in `~/.config/gr8/declined-logins`, so gr8 doesn't ask again; `gr8 --login` still
works. Without a terminal, gr8 doesn't ask.

`gr8 --login NAME` copies the tool's tokens from its own file into the Secret
`gr8/login-NAME`, and applies a SecurityProfile that injects the access token into
requests to the login's hosts and, when the tool refreshes, handles the refresh
exchange at its token endpoint. A sandboxed run of one of the login's commands
sees the tool's file with stand-ins at exactly the token keys, and may reach the
login's hosts without listing them.

When the sandboxed tool refreshes, the proxy sends the real refresh token, keeps the
new tokens the response carries, and gives the tool stand-ins. The node writes the
new tokens back to the Secret. While the command runs, gr8 keeps the Secret and the
host's file in step, whichever expires later winning, so the tool outside the
sandbox keeps working after a refresh inside it retires its old refresh token.

gr8 knows `claude` and `codex` (signed in with ChatGPT: `~/.codex/auth.json`, its
access token for `chatgpt.com`, refreshed at `auth.openai.com`). Codex saves a refresh
by renaming a new `auth.json` into place, which the sandbox's stand-in copy doesn't
allow, so a refresh inside the sandbox reaches the Secret but not Codex's copy: the
turn that hit an expired token fails, and the next one works with the new token. gr8
marks the stand-in copy refreshed when the run starts, so Codex doesn't retry that on
every request. gr8 also knows these logins of other agents, each read from the agent's own file:

| Login | Command | File in `~` | Token goes to | Sign in |
|---|---|---|---|---|
| `gemini` | `gemini` | `.gemini/oauth_creds.json` | `cloudcode-pa.googleapis.com`, `www.googleapis.com`; refreshed at `oauth2.googleapis.com` | Login with Google, without `GEMINI_FORCE_ENCRYPTED_FILE_STORAGE` |
| `opencode-chatgpt`, `opencode-copilot` | `opencode` | `.local/share/opencode/auth.json` | `chatgpt.com`, refreshed at `auth.openai.com`; `api.githubcopilot.com` | `opencode auth login` |
| `kilo-chatgpt`, `kilo-copilot` | `kilo`, `kilocode` | `.local/share/kilo/auth.json` | as OpenCode's | `kilo auth login` |
| `cline-chatgpt` | `cline` | `.cline/data/settings/providers.json` | `chatgpt.com`, refreshed at `auth.openai.com` | the OpenAI Codex provider |
| `goose-chatgpt` | `goose` | `.config/goose/chatgpt_codex/tokens.json` | `chatgpt.com`, refreshed at `auth.openai.com` | `goose configure`, ChatGPT |
| `copilot` | `copilot` | `.copilot/config.json` | `api.github.com`, `*.githubcopilot.com` | turn on `storeTokenPlaintext`, then `/login` |
| `auggie` | `auggie` | `.augment/session.json` | your tenant, `*.api.augmentcode.com` | `auggie login` |
| `amp` | `amp` | `.local/share/amp/secrets.json` | `ampcode.com` | `amp login` |
| `aider-anthropic`, `aider-openai` | `aider` | `.aider.conf.yml` (`anthropic-api-key`, `openai-api-key`) | `api.anthropic.com` as `x-api-key`; `api.openai.com` | put the key there |

OpenCode's and Kilo's two logins share a file; carried together, the sandbox's copy
holds stand-ins for both. Some logins aren't ones gr8 can carry, and their agents
still run sandboxed without them: Kilo's own account signs each refresh with a key
of its own and checks the token's claims; Cline's own account refreshes in a form
of its own; Droid encrypts its credentials file; Goose's Copilot login trades its
token for another; Aider's `.env` files aren't JSON or YAML; and Pi's and Cursor
Agent's logins read the token itself, which a stand-in can't satisfy. For those, use
an API key, or a login above that the agent also offers.

Describe any other tool's login in `~/.config/gr8/logins.yaml`:

```yaml
acme:
  commands: [acme]                      # the commands it is for
  file: .config/acme/credentials.json   # relative to $HOME; YAML if .yaml or .yml
  accessToken: oauth/access_token       # key paths, split on / (keys may hold dots)
  refreshToken: oauth/refresh_token     # optional
  expiresAt: oauth/expires_at           # optional
  expiresUnit: seconds                  # milliseconds (default), seconds or rfc3339
  inject:
    hosts: [api.acme.example]
    header: authorization               # the default
    template: "Bearer {{ .Token }}"     # the default
  refresh:                              # optional: the OAuth token endpoint
    hosts: [auth.acme.example]
    path: /oauth/token
  allow: [cdn.acme.example]             # optional: other hosts it reaches, with no token
```

A key path's keys are split on `/`. Within a key, `~1` stands for `/` and `~0` for
`~`, as in a JSON Pointer, so Amp's `"apiKey@https://ampcode.com/"` is
`apiKey@https:~1~1ampcode.com~1`. A `*` is a map's only entry, for a key that holds a
user's name: Copilot's token is `copilotTokens/*`, under
`"https://github.com:<login>"`. With more than one entry, `*` matches none. A key path
can't hold `,` or `#`.

A policy file can carry a stored login for one run: `credentials: [{from:
login:acme}]`.

An API key works the same way, with a SecurityProfile rule that targets
`x-api-key` and a stand-in in the command's environment. See
[credential injection](design-agent-egress.md#3-credential-injection).

Every stand-in contains `gr8s-injected`, and each credential is bound to the hosts
its rules inject for. A request that would carry a stand-in anywhere else, or on a
path no rule covers, gets `403` with a body that says which header, for what
request, and where the Pod's credentials are bound. Nothing real can leak this
way, and the client learns why instead of seeing the server's `401`.

## Policy files

One file can say everything a command gets. `gr8 claude` reads
`~/.config/gr8/policies/claude.yaml`, else the working directory's
`.gr8/claude.yaml`; `--policy NAME` picks `~/.config/gr8/policies/NAME.yaml`, and
`--policy FILE` a file.

```yaml
apiVersion: gr8.gr8s.io/v1alpha1
kind: Policy
metadata: {name: claude}
spec:
  hosts: [api.anthropic.com, platform.claude.com, "*.githubusercontent.com"]
  credentials:
  - from: env:GITHUB_TOKEN                 # or file:~/.config/gh/hosts.yml#github.com/oauth_token,
                                           # or login:NAME, a stored login
    hosts: [api.github.com, github.com]
    header: authorization                  # the default
    template: "Bearer {{ .Token }}"        # the default
    env: GH_TOKEN                          # the sandbox gets its stand-in in $GH_TOKEN
    prefix: gho_                           # optional: the stand-in starts gho_
    paths: [/repos/atgreen/, =/user]       # optional: path prefixes, =PATH exact
    methods: [GET, POST]                   # optional: only these methods
  home:
    readWrite: [.claude/, .claude.json]
    readOnly: [.agents, .config/git]
  env: {EDITOR: vi}
  egress:                                  # as a SandboxProfile's spec.egress
    enforcement: Audit
    binaries:
    - hosts: [api.github.com]
      paths: [/usr/bin/gh, /usr/bin/git]
  desktop: {audio: false}                  # display, audio and gpu default to on
  resources: {cpu: "4", memory: 8Gi}
  run:                                     # on the host, as you: see below
    before: git fetch --quiet
    after: notify-send "gr8: $GR8_COMMAND exited $GR8_EXIT"
```

gr8 turns it into resources for the one run, scoped to its Pod by the
`gr8s.io/gr8-run` label: a ClusterNetworkPolicy allowing `hosts` and the
credentials' hosts; a Secret per credential, read from its source on your
machine when the run starts, and a SecurityProfile injecting them; and, for
`egress`, a SandboxProfile for this run alone (`spec.run`), which the node prefers
to any other for it. The Secrets and SecurityProfile are owned by the Pod, so they
go with it even if gr8 doesn't; gr8 deletes everything when the run ends. Flags
win over the file. A missing credential stops the run before it starts.

**A policy the sandbox could edit isn't trusted as it stands.** The command may
write its working directory, so a `.gr8/` policy there could be widened by the very
agent it confines. gr8 shows such a policy and asks before using it, records your
approval by its content, and asks again, showing what changed, whenever it differs.
Without a terminal to ask on, gr8 refuses it. Policies in `~/.config/gr8/policies`,
which the sandbox can't write, are used as they are.

An existing `.gr8` is read-only to the command, so it can't change the policy it
runs under; a `.gr8` it makes is named when the run ends, and asked about before
the next run uses it. When you answer a prompt with "always" or "never", gr8 edits
the policy you approved, not the file as it is then, and leaves it alone if it
changed meanwhile. The prompt shows carriage returns, control characters and
characters that reorder or hide text as escapes, such as `\r` and `\u202e`, so a
policy can't show one thing and contain another, and it quotes run scripts whole.

### Scripts around a run

`run.before` and `run.after` are shell scripts that run on your machine, as you
and outside the sandbox, in the directory you started gr8 in. They are for what
the sandbox can't or shouldn't do itself: start a service on the host, set up a
worktree, fetch something with your own credentials, or tell you the run ended.

- `before` runs once the sandbox is ready, just before the command. If it fails,
  the command doesn't run, and gr8 exits 126.
- `after` runs when the command exits, whatever its status. It doesn't run when the
  command never started, or while it goes on in a session you left; a failing
  `after` is reported and doesn't change gr8's exit status.
- Both get your environment, plus `GR8_COMMAND` (the command's name), `GR8_RUN`
  (its Pod) and `GR8_DIR`; `after` also gets `GR8_EXIT`. Their output goes to your
  terminal, and their input is empty.

The scripts are written in the policy, not named by path, so approving a project's
`.gr8/` policy approves their exact text, and gr8 says when a policy it asks about
has them. A script that runs a file from the working directory, which the
sandbox can write, runs whatever the command left there.

## SandboxProfiles

A `gr8.gr8s.io/v1alpha1` SandboxProfile says what a command gets. It is
cluster-scoped, so only a cluster administrator can write one.

```yaml
apiVersion: gr8.gr8s.io/v1alpha1
kind: SandboxProfile
metadata: {name: claude}
spec:
  commands: [claude]
  namespaceSelector: {matchLabels: {team: a}}   # optional
  home:
    readWrite: [.claude/, .claude.json]
    readOnly: [.agents, .config/gh]
    placeholders: [.claude/.credentials.json]  # shown with stand-in tokens
  env:
    ANTHROPIC_API_KEY: gr8s-injected           # a stand-in the proxy replaces
  egress:
    tls: Terminate               # the default; or Passthrough
    passthroughHosts: ["*.pinned.example"]
    enforcement: Enforce         # the default; or Audit
    binaries:                    # only these programs may reach these hosts
    - hosts: [api.github.com]
      paths: [/usr/bin/gh, /usr/bin/git]
```

- `home` paths are relative to `$HOME` and may not climb out of it. A `readWrite`
  path ending in `/` is a directory, which gr8 makes when it's missing; otherwise
  a command's first run makes it inside the sandbox only, and it is lost. Without
  a SandboxProfile, `claude` gets `readWrite: [.claude/, .claude.json,
  .cache/claude/, .cache/claude-cli-nodejs/, .local/state/claude/]` and
  `readOnly: [.local/share/claude, .agents]`, where coding agents share skills (the
  paths nono's claude pack grants). A profile replaces
  that, so name those too. Links in a granted directory that point outside it,
  such as `~/.agents/skills` into a checkout, need their targets granted.
- `egress.enforcement: Audit` reports a request that breaks a rule and forwards
  it: a `Host` other than the name the connection was admitted by (domain
  fronting), or a stand-in nothing injects. `Enforce` refuses such a request.
- `egress.binaries` narrows a host to the programs that may reach it:
  `[{hosts: [api.github.com], paths: [/usr/bin/gh, /usr/bin/git]}]` lets only `gh`,
  `git` and what they run reach api.github.com, so `curl` inside the sandbox can't.
  Paths are the program's real file as the sandbox sees it, symlinks resolved
  (`readlink -f $(which gh)`); `*` matches within a path segment and `**` across
  them. Every connection event names the program that opened it.
- `namespaceSelector` limits the profile to the gr8 Pods of the namespaces it
  selects. For a command, a profile whose selector matches wins over one without
  a selector, then the first by name. gr8 and the node choose the same profile:
  gr8 for the home grants, the node for `egress`.

The node reads only `commands`, `namespaceSelector` and `egress`. It chooses the
profile from the Pod's command label and its namespace, never from anything the
Pod itself sets.

## In a Pod gr8 didn't make

`gr8 --in-pod` runs a command as a container's first process, for a Pod something
else made, such as a [multigr8](https://github.com/atgreen/multigr8) session's. The
container is already the command's view, and gr8s fences its network and credentials
from the run's Gr8Run, so gr8 does only what is left inside the Pod:

- confines the command with Landlock: it may write the working directory, `$HOME`,
  `/tmp` and what `--rw` or the policy grants, and read the rest;
- tells the agent it is sandboxed, as [above](#what-an-agent-is-told), and in
  `GR8_AGENT_CONTEXT` for a wrapper that starts the agent itself;
- passes signals on to the command, reaps every process that ends, as PID 1 must, and
  exits with the command's status.

```sh
gr8 --in-pod [--cwd DIR] [--rw PATH] [--ro PATH] [--policy FILE] -- COMMAND [ARG...]
```

`--policy` reads a policy file, or a Gr8Run's `spec.policy`, for its `home` grants
(relative to `$HOME`) and `env`. A Pod can't hide files yet, so a policy with `hide`
is refused.

gr8 is static, so it runs in any image. Each release publishes it alone, as
`ghcr.io/atgreen/gr8:VERSION`, for a Pod to mount read-only as an image volume and run
first (`make image` builds it locally):

```yaml
spec:
  containers:
  - name: agent
    image: registry.fedoraproject.org/fedora-toolbox:44
    command: ["/opt/gr8/gr8", "--in-pod", "--", "claude"]
    volumeMounts:
    - {name: gr8, mountPath: /opt/gr8, readOnly: true}
  volumes:
  - name: gr8
    image: {reference: "ghcr.io/atgreen/gr8:VERSION", pullPolicy: IfNotPresent}
```

Pod Security's `restricted` level allows no image volume. There, an init container
running the same image copies gr8 into an `emptyDir` with `gr8 --install DIR`:

```yaml
spec:
  initContainers:
  - name: gr8
    image: ghcr.io/atgreen/gr8:VERSION
    command: ["/gr8", "--install", "/opt/gr8"]
    volumeMounts:
    - {name: gr8, mountPath: /opt/gr8}
  containers:
  - name: agent
    image: registry.fedoraproject.org/fedora-toolbox:44
    command: ["/opt/gr8/gr8", "--in-pod", "--", "claude"]
    volumeMounts:
    - {name: gr8, mountPath: /opt/gr8, readOnly: true}
  volumes:
  - name: gr8
    emptyDir: {}
```

## Limits

- **Linux only.** gr8 needs a gr8s node on the same host.
- **No X11 or D-Bus.** An X11 client can read every other window and every key,
  and a D-Bus session client can start processes outside the sandbox, so neither
  is offered. Wayland apps work; an app that needs a portal or notifications runs
  without them.
- **HTTP/1.1 through termination.** A client that speaks only HTTP/2 or gRPC
  needs a passthrough host.
- **Certificate pinning.** A client that pins certificates, or ignores both the
  system trust bundle and the CA variables, fails the TLS handshake. List its
  hosts in `passthroughHosts`.
- **Non-HTTP over TLS.** A terminated connection must carry HTTP. Other protocols
  over TLS to an allowed host, such as IMAPS, need a passthrough host. Protocols
  where the server speaks first, such as SSH, are relayed as they are. For git over
  SSH, give the key as an `sshKey` credential rather than granting `~/.ssh` with
  `--ro`, which hands the sandbox the key itself.

## Kubernetes tools on your runs

Each run is an ordinary Pod in your namespace, so the usual tools see it, with
gr8's kubeconfig (`~/.config/gr8/kubeconfig`):

```console
$ kubectl get pods                  # your runs, gr8-COMMAND-SUFFIX
$ kubectl top pods                  # their CPU and memory
$ gr8s dashboard --kubeconfig ~/.config/gr8/kubeconfig
```

The same objects work on a gr8s cluster you already run: with that cluster's
kubeconfig (`--kubeconfig`, or `$GR8_KUBECONFIG`), gr8 runs the command on the
cluster's node for this machine, or the one `--node` names, under the policies
and profiles you wrote for your own. gr8s passes all 462 cases of the upstream
Kubernetes v1.37 `certified-conformance` selection
([results](https://github.com/atgreen/gr8s/blob/main/docs/CONFORMANCE.md)).

## Troubleshooting

| Symptom | Cause |
|---|---|
| `Could not resolve host` (curl exit 6) | No policy allows the name. Use `--allow` or a ClusterNetworkPolicy. |
| `403` with "carries a gr8 stand-in credential" | The request sent a stand-in to a host or path no rule injects for. The body names where the credential is bound. |
| `421 Misdirected Request` | The request's `Host` differs from the name it connected to. |
| A TLS handshake error to an allowed host | The client doesn't trust the egress CA, or pins certificates. Use `passthroughHosts`. |
| `gr8: the sandbox didn't start within 2 minutes` | The node is not ready, or the `gr8` namespace's Pod Security level is not `privileged`. gr8 creates that namespace with it. `gr8 -v` shows the Pod's state. |
| `gr8s doesn't run sandboxes on this machine` | No gr8s node has this host's address. Run `gr8 --setup`, or name a node with `--node`. |
| `can't reach gr8s` | gr8s-server isn't running, or the kubeconfig names an address it doesn't serve. `gr8 -v` shows the connection error. |

Errors name the sandbox, not the Pod, node or API call behind it; `gr8 -v` adds
that detail on a `gr8: in detail:` line.

For the design and security model, see
[design-agent-egress.md](https://github.com/atgreen/gr8s/blob/main/docs/design-agent-egress.md).

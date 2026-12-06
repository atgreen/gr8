# Changelog

Notable changes to gr8. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Changes before gr8 moved to this
repository are in the [gr8s changelog](https://github.com/atgreen/gr8s/blob/main/CHANGELOG.md).

## [Unreleased]

### Added

- gr8 knows twelve more coding agents (podster-umv6.1): OpenCode, Kilo Code, Gemini
  CLI, Copilot CLI, Amp, Cursor Agent, Cline, Goose, Pi, Auggie, Droid and Aider. Each
  gets its own state in your home, as agent-safehouse's profiles grant it and as each
  agent's source shows, and what in it, or in the project, starts MCP servers, hooks,
  plugins or commands, or widens what the agent may do, is read-only: `.gemini/settings.json`,
  `opencode.json`, `.cursor/mcp.json`, `.factory/hooks.json`, `.github/copilot/settings.json`,
  `.aider.conf.yml` and the like (see the table in docs/gr8.md). Pi, Auggie and Droid
  are told they're sandboxed with `--append-system-prompt`, and Goose with `--system`.
  `--login` for these agents comes separately.
- A login's key paths can name a key holding `/` or `~`, as a JSON Pointer does with
  `~1` and `~0`, and `*` names a map's only entry (podster-umv6.2). Amp keeps its key
  under `"apiKey@https://ampcode.com/"`, and Copilot CLI its token under
  `"https://github.com:<login>"`, so neither could be described before. A key path
  holding `,` or `#` is refused, as the sandbox couldn't read it.
- `gr8 --login` knows the other agents' logins that fit (podster-umv6.3): `gemini`,
  `opencode-chatgpt`, `opencode-copilot`, `kilo-chatgpt`, `kilo-copilot`, `cline-chatgpt`,
  `goose-chatgpt`, `copilot`, `auggie`, `amp`, and Aider's API keys as `aider-anthropic`
  and `aider-openai`. Each reads the agent's own file, and when the file isn't there,
  gr8 says how to sign in so it is, such as Copilot CLI's `storeTokenPlaintext`.
  docs/gr8.md lists the logins gr8 can't carry, and why.

### Fixed

- Two logins kept in one file no longer show each other's real tokens in the sandbox
  (podster-umv6.3). Each login's stand-in copy was made from the real file and bound
  over it in turn, so the last copy held the other login's real token. They now share
  one copy with stand-ins for both. No login gr8 knew shared a file before
  OpenCode's and Kilo's.

## [v0.1.8] — 2026-12-02

### Fixed

- gr8's image runs (multigr8-0e2): in v0.1.7's, `/gr8` was not executable, since the
  release copied the binary as an artifact download left it. The release now smoke-tests
  the image (`--version`, `--install`) before it publishes it.

## [v0.1.7] — 2026-12-02

### Added

- `gr8 --in-pod` runs a command as a container's first process, in a Pod gr8 didn't
  make, such as a multigr8 session's (multigr8-1uy.5). It confines the command with
  Landlock to the working directory, `$HOME`, `/tmp` and what it is granted, tells the
  agent it is sandboxed (also in `GR8_AGENT_CONTEXT`), passes signals on, reaps every
  process that ends, and exits with the command's status. gr8s fences the rest from
  the run's Gr8Run.
- Each release publishes `ghcr.io/atgreen/gr8:VERSION`, an image holding gr8 alone,
  for amd64 and arm64, for a Pod to mount as an image volume and run as
  `gr8 --in-pod` (multigr8-1uy.6). `make image` builds it locally.
- `gr8 --install DIR` copies gr8 into `DIR`, for a namespace whose Pod Security
  (`restricted`) allows no image volume: an init container running gr8's image puts it
  in an `emptyDir` the agent's container runs it from (multigr8-1uy.14).

### Changed

- gr8 needs, and its release carries, gr8s 1.37.2+gr8s.24. With it, gr8 runs and
  multigr8 sessions made after one whose namespace token was kept get their
  stand-ins again (see the gr8s changelog, podster-42oa).

## [v0.1.6] — 2026-12-02

### Added

- `gr8 --dashboard` opens the gr8s dashboard as you (podster-1hjf). It runs `gr8s
  dashboard` with the kubeconfig gr8 uses, which `gr8s dashboard` doesn't look for
  itself; arguments after `--` go to it, as in `gr8 --dashboard -- --port 9090`.

### Changed

- gr8 needs, and its release carries, gr8s 1.37.2+gr8s.23. With it, the egress
  proxy no longer dials a private or loopback address a sandbox names and no longer
  hands a sandbox real OAuth tokens from a refresh answered chunked; a sandbox can
  no longer end its node's agent with a bad DNS query; a gr8 user's Pod can mount
  only host paths that user can reach; a gr8 run's kubectl works from its first
  command; and HA control planes no longer let a witness act as a voter (see the
  gr8s changelog).

### Fixed

- Refreshed login tokens can no longer be written where the sandbox points
  (podster-jk0f). gr8 wrote them first to `FILE.gr8` beside the login's file, a
  name the sandbox could make a link into the project, and the rename then left
  the link in place of the file. They now go to a new temporary file that follows
  no link, which is made `0600`.
- A sandboxed claude can no longer add an MCP server, or allow itself tools, for
  claude on the host (podster-3hqo). gr8 saved `~/.claude.json` back whole, and an
  MCP server the sandbox added there ran unsandboxed the next time you ran claude.
  The sandbox's changes to `mcpServers`, and per project to `mcpServers`,
  `enabledMcpjsonServers`, `enableAllProjectMcpServers`, `allowedTools` and
  `hasTrustDialogAccepted`, are no longer saved, and gr8 names them; the rest of
  the file is.
- A sandbox can no longer swap a submodule's git hooks (podster-q9fk). A
  submodule's `hooks` and `config` were read-only, but the directory holding them
  wasn't, so the sandbox could rename `.git/modules/lib` aside and make a new
  `lib` whose hooks git on the host then ran. Every directory from `.git/modules`
  down to each submodule's repository is now pinned, as `.git` is.
- A sandbox can no longer forge a git worktree so that its next run is granted
  the real home, or anything else (podster-5ln6). In a directory with no `.git`,
  it could write a repository, worktree metadata and a `.beads` symlink, and gr8
  granted what the symlink named. gr8 now grants a worktree's repository only
  where the sandbox can't write, by its real path, and never a symlinked `.beads`.
- The sandbox can no longer have the Pod's session run a command outside it
  (podster-l07v). On kernels before Landlock ABI 6 (Linux 6.12), the sandbox
  reached hold's session socket and could start or take over the session; hold
  now answers only peers in its own user namespace, which the sandbox has left.
- A sandboxed claude's changes to `~/.claude.json` are kept when another claude
  session on the host changed it meanwhile (podster-0ii.9). gr8 dropped them, saying
  the file "changed outside the sandbox meanwhile", and Claude Code rewrites it on
  every run. A JSON object changed on both sides is now merged key by key; where both
  changed the same key, this machine's value stays and gr8 names the key. Other
  files changed on both sides are still left as they are.

## [v0.1.5] — 2026-12-01

### Added

- gr8 says plainly when gr8s is too old, rather than failing with a 403 or 404 or
  weakening its guarantees (podster-5c2b.2, podster-v11u). Before it starts a run it
  reads the server's version and that of this machine's node, and refuses a gr8s
  release older than the one its packages carry (v1.37.2-gr8s.17), naming which is
  old. A node older than gr8s.12 doesn't know gr8's `gr8_` credential stand-ins and
  overwrote every request's credential instead of swapping them. Builds that aren't
  releases aren't checked.

### Changed

- gr8 needs, and its release carries, gr8s 1.37.2+gr8s.17 (podster-5by4). With it,
  an exec in a sandbox no longer fails as it ends or reports exit 0 for a lost
  status, SSH through the egress proxy no longer hangs, a run is no longer held for
  a minute over a host it never asked for, and nodes keep their sessions under
  heavy Pod churn.
- gr8's errors speak of the sandbox, not of Pods, nodes and kubeconfigs, and say
  what to do: "the sandbox didn't start within 2 minutes" for "Pod ... did not
  start", "gr8s doesn't run sandboxes on this machine: gr8 --setup makes it" for "no
  node has an address of this host", "can't reach gr8s ... sudo systemctl start
  gr8s-server" for a refused connection, and "gr8 has no credential for gr8s (gr8
  --setup gets one)" for "loading kubeconfig" (podster-5c2b.5). `gr8 -v` adds the
  Pod, node or API error behind one on a `gr8: in detail:` line.

### Fixed

- The SandboxProfile gr8 makes for a policy's `egress` is named for the run's Pod and
  a digest of its namespace, as the `--allow` ClusterNetworkPolicy now is, not the
  Pod's name alone (podster-g4nm.42). Another user's run of the same name made gr8's
  create fail. Cleaning up a run an older gr8 left also deletes its Pod-named profile
  when its `spec.run` and namespace say it is that run's.
- The ClusterNetworkPolicy gr8 makes for `--allow`, or when the user allows a host
  at the terminal, is named for the run's Pod and a digest of its namespace, as
  `gr8-claude-ab12c-<12 hex>`, not the Pod's name alone (podster-g4nm.39). The policy
  is cluster-scoped and a Pod's name is unique only in its namespace, so another
  user's run of the same name made gr8's create fail. Cleaning up a run an older gr8
  left also deletes its Pod-named policy when its subject says it is that run's.
- A gr8 built with a plain `go build` says it must be statically linked, rather than
  failing every run with "container is in CONTAINER_EXITED state" (podster-hkp2). The
  sandbox runs gr8 itself with no dynamic loader; `make gr8` and the releases build it
  statically.
- ssh works in a sandbox on Fedora. It stopped with `Bad owner or permissions on
  /etc/crypto-policies/back-ends/openssh.config`: in the sandbox's user namespace the
  host's root owns nothing, and ssh refuses an Included file root doesn't own. gr8's
  copy of `/etc/ssh/ssh_config.d` now carries the files its configs Include as your
  own, and keeps the ones that are links, such as systemd's `20-systemd-ssh-proxy.conf`,
  which it dropped (podster-wv1w.26).

## [v0.1.4] — 2026-11-30

### Added

- A policy credential of `kind: signingKey` is a key the sandbox's git signs commits
  with through gr8s's signing agent, never holding it. gr8 binds the node's
  `/run/gr8s/ssh-agent.sock` into the sandbox as `SSH_AUTH_SOCK` and sets git's
  `gpg.format=ssh`, `user.signingkey` and `commit.gpgsign` in its environment;
  `namespaces` (git by default) says what it may sign. gr8 refuses it when the
  host's gr8s serves no signing agent (podster-0ii.4).

### Changed

- The agent's context says its commits may be signed through gr8's agent with a key
  it never sees, and to report a failed signature rather than commit unsigned.
- gr8 needs, and its release carries, gr8s 1.37.2+gr8s.13, which brings the
  SigningKey rule and the node's signing agent.

## [v0.1.3] — 2026-11-30

### Added

- A policy credential of `kind: clientCertificate` is a certificate, from `from`, and
  its key, from `keyFrom` or the same file, that gr8s's proxy presents on the TLS
  handshake with the credential's hosts. The sandbox gets nothing for it
  (podster-wv1w.32).
- A policy credential of `kind: sshKey` is an SSH key that gr8s's SSH bastion logs in
  to the credential's hosts with, so `ssh HOST COMMAND`, and git over SSH, work
  without the key in the sandbox. The host's key must match one in `known_hosts`
  (`knownHostsFrom`, by default `~/.ssh/known_hosts`); `user` sets who logs in, and
  `ports` the hosts' SSH ports, 22 by default. The sandbox's ssh trusts the bastion
  through an `@cert-authority` line gr8 adds in `/etc/ssh/ssh_config.d`. Commands
  are relayed, not an interactive shell, and a key with a passphrase can't be used
  yet (podster-wv1w.31, .36).
- A credential's `ttl` (a duration such as `30m`) ends its stand-in before the run
  does (podster-wv1w.30).

### Changed

- A stand-in is `gr8_` and 32 hex digits, after the credential's `prefix`, and
  unique to the run, as KeyFence's are, in place of `gr8s-injected-`
  (podster-wv1w.30).
- gr8 needs, and its release carries, gr8s 1.37.2+gr8s.12, which brings client
  certificates, SSH keys through its `gr8s-ssh` bastion, the new stand-ins and the
  SecurityProfile admission they need.

### Fixed

- gr8 runs in a git worktree, and in a project whose `.codex` or `.claude` is a
  file. It stopped with `.git/hooks: not a directory` (or `.codex/rules`), as a
  path it keeps read-only can't exist under a file, which it took for an error.
- A login refreshed on the host between runs is no longer overwritten. The next run
  took the cluster's copy as the newer one and wrote its retired tokens over the
  host's fresh ones, so both failed with "OAuth token revoked". gr8 now remembers
  which copy the host and cluster last agreed on (`~/.config/gr8/logins/NAME.synced`)
  and starts each run from it.
- `gr8 claude` allows `downloads.claude.ai`, which Claude Code fetches from on its
  first start. gr8 asked about it, and its prompt took the first keys typed to
  Claude. A login in `~/.config/gr8/logins.yaml` names such hosts in `allow`; they
  get no token.

## [v0.1.2] — 2026-11-29

### Added

- `install.sh` installs gr8 and gr8s from the newest release, or `GR8_VERSION`, on
  an RPM- or DEB-based system:
  `curl -fsSL https://raw.githubusercontent.com/atgreen/gr8/main/install.sh | sh`.
  It checks the packages against the release's `SHA256SUMS`, stops on a kernel
  gr8 can't run on or beside another Kubernetes, and then starts gr8s and saves your
  gr8 credential with `gr8 --setup`, unless `GR8_NO_START=1`.
- `gr8 codex` runs OpenAI's Codex CLI as `gr8 claude` runs Claude Code. It gets
  `~/.codex` for its state; `gr8 --login codex` moves its ChatGPT login into the
  cluster, so the sandbox holds stand-ins; and it is told about the sandbox and the
  run's namespace through `developer_instructions`. Its config, profiles, hooks,
  `.env`, rules and installed copy stay read-only, in `~/.codex` and in a project's
  `.codex`. A refresh inside the sandbox fails the turn that needed it, since Codex
  can't save it there; the next turn has the new token.

### Changed

- gr8 needs, and its release carries, gr8s 1.37.2+gr8s.11, which carries the
  sandbox's pause image, so no new node fetches it before its first Pod.
- `gr8 --setup`, and so `install.sh`, has this machine's node fetch the sandbox's
  image once it is ready, with a spinner showing what the node is doing, so a new
  machine's first `gr8` run starts in under a second rather than waiting a quarter
  of a minute for it. A pull that fails is retried as the node retries it; one that
  still fails after two minutes is left to the first run.
- What gr8 tells an agent about its run puts the run's namespace right after the
  network limits, and says to run any container it needs there with kubectl; an
  agent whose run has no namespace is told so, and to tell the user when a task
  needs a container.

### Security

- `claude` keeps writing its state in `~/.claude`, but `~/.claude/settings.json`,
  `settings.local.json` and `plugins` are read-only in the sandbox: their hooks run
  when you next start `claude` outside gr8, so a sandboxed run could plant code
  there. One it makes is named when the run ends (podster-70q1).
- gr8 asks about, counts and shows a host a run reached or was refused only when it
  is a host name or an address. The sandbox chooses the name, in a TLS server name, a
  Host header or a DNS query, and control characters in it could redraw the question
  over a host you never saw; such a name is never asked about, so it stays refused. A
  refused program's path and its rule are shown on one line, control characters
  escaped (podster-g4nm.16).

## [v0.1.1] — 2026-11-29

### Changed

- A question gr8 asks while a command runs is hard to miss: its row is black on
  yellow, the terminal's bell rings, and the window title names it until you answer,
  then goes back to what it was.
- When gr8s-server doesn't start on gr8's first run, gr8 says why, from the
  journals of gr8s-server and gr8s-kms, rather than only "exit status 1".
- The README's install link goes to the releases page, which lists pre-releases;
  "latest" skipped them.

## [v0.1.0] — 2026-11-29

### Added

- A policy's `run.before` and `run.after` scripts run on the host, as you, just
  before the command and when it exits, with `GR8_COMMAND`, `GR8_RUN`, `GR8_DIR`
  and `GR8_EXIT`. A failing `before` stops the run. Approving a project's policy
  approves their text, and gr8 says that they run outside the sandbox.
- Each run gets a namespace of its own on gr8s, deleted when it ends, where the
  command's `kubectl` can run Pods: as you, under the run's network policy and its
  share of CPU and memory, and nothing else on the cluster. The sandbox reaches the
  API through the egress proxy, which injects the run's token; the sandbox holds a
  stand-in. Needs gr8s with podster-1prn; `--no-cluster` turns it off.

- gr8 has a repository and a release of its own. Its RPM and DEB install only
  `/usr/bin/gr8` and depend on the gr8s package, which no longer ships gr8.
- `gr8 --version`.
- Each release carries the gr8s packages gr8 depends on, so one release page
  installs both: `sudo dnf install ./gr8*.rpm`.
- `$GR8_KUBECONFIG` names gr8's own kubeconfig, so `$KUBECONFIG` can point at
  another cluster for the command: `gr8 --env KUBECONFIG --ro ~/.kube/work bash`
  gives a shell whose kubectl works on that cluster, while gr8 runs it on this one.

### Removed

- `gr8 --undo` and `--redo`, and the snapshot of the working directory gr8 took
  before each run for them, in `~/.local/state/gr8/undo`, which can be deleted.
  `gr8 --history` no longer lists the files a run changed.

### Security

Fixes from a security review of this release (podster-1gmg):

- Answering "always" or "never" to a host prompt could approve changes the
  sandboxed command made meanwhile to a working-directory `.gr8` policy, such as
  a `run.before` script; gr8 now edits the policy you approved and refuses if the
  file changed. An existing `.gr8` is now read-only to the command.
- A `.git` file the command wrote could make the next run grant any directory,
  your home included, read-write. gr8 now grants only a worktree's or submodule's
  own repository, never home or above it, and keeps a `.git` file read-only.
- gr8 could follow a link the command planted beside a `.gr8` policy and
  overwrite a file of yours when it edited the policy; it now writes through a
  held directory and follows no link there.
- A policy's carriage returns or Unicode format characters could hide lines in
  the approval prompt; they are now shown as escapes, and run scripts are quoted.
- `.claude/settings.local.json` and submodules' git hooks and config under
  `.git/modules` were writable; they are now protected like the rest.
- gr8 no longer starts in `$HOME` or a directory above it, where the command could
  write all of your home, without `--share-home`; with it, `~/.config/gr8`,
  `~/.ssh`, `~/.gnupg` and the shells' startup files stay read-only.

### Fixed

- **Security:** a policy's `egress.binaries`, which lets only named programs reach a
  host, could let any program reach it in a command's first moments: gr8 made the
  run's SandboxProfile after its Pod. It is now made first (podster-1npq).
- A program refused a host the policy allows is reported as such ("the policy refused
  github.com to /usr/bin/curl: only /usr/bin/git may reach it"), not with advice to
  add the host, which wouldn't help.
- A command that ends in its first second or two no longer loses its refusal report:
  gr8 waits for its node's flow events to catch up (podster-83u4).
- A fast command at a terminal no longer ends with client-go's "Encoding terminal size
  failed" or a needless "reconnecting" banner.

### Changed

- gr8 reads the kubeconfig its setup wrote, `~/.config/gr8/kubeconfig`, before
  `$KUBECONFIG`, not after: a `$KUBECONFIG` for some other cluster no longer sends
  gr8's runs there.

[Unreleased]: https://github.com/atgreen/gr8/compare/v0.1.8...HEAD
[v0.1.8]: https://github.com/atgreen/gr8/compare/v0.1.7...v0.1.8
[v0.1.7]: https://github.com/atgreen/gr8/compare/v0.1.6...v0.1.7
[v0.1.6]: https://github.com/atgreen/gr8/compare/v0.1.5...v0.1.6
[v0.1.5]: https://github.com/atgreen/gr8/compare/v0.1.4...v0.1.5
[v0.1.4]: https://github.com/atgreen/gr8/compare/v0.1.3...v0.1.4
[v0.1.3]: https://github.com/atgreen/gr8/compare/v0.1.2...v0.1.3
[v0.1.2]: https://github.com/atgreen/gr8/compare/v0.1.1...v0.1.2
[v0.1.1]: https://github.com/atgreen/gr8/compare/v0.1.0...v0.1.1
[v0.1.0]: https://github.com/atgreen/gr8/releases/tag/v0.1.0

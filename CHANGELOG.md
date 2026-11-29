# Changelog

Notable changes to gr8. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Changes before gr8 moved to this
repository are in the [gr8s changelog](https://github.com/atgreen/gr8s/blob/main/CHANGELOG.md).

## [Unreleased]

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

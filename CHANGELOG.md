# Changelog

Notable changes to gr8. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Changes before gr8 moved to this
repository are in the [gr8s changelog](https://github.com/atgreen/gr8s/blob/main/CHANGELOG.md).

## [Unreleased]

### Added

- gr8 has a repository and a release of its own. Its RPM and DEB install only
  `/usr/bin/gr8` and depend on the gr8s package, which no longer ships gr8.
- `gr8 --version`.
- Each release carries the gr8s packages gr8 depends on, so one release page
  installs both: `sudo dnf install ./gr8*.rpm`.
- `$GR8_KUBECONFIG` names gr8's own kubeconfig, so `$KUBECONFIG` can point at
  another cluster for the command: `gr8 --env KUBECONFIG --ro ~/.kube/work bash`
  gives a shell whose kubectl works on that cluster, while gr8 runs it on this one.

### Changed

- gr8 reads the kubeconfig its setup wrote, `~/.config/gr8/kubeconfig`, before
  `$KUBECONFIG`, not after: a `$KUBECONFIG` for some other cluster no longer sends
  gr8's runs there.

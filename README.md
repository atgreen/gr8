# gr8

[![CI](https://github.com/atgreen/gr8/actions/workflows/test.yml/badge.svg)](https://github.com/atgreen/gr8/actions/workflows/test.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Run coding agents, and anything else, in a sandbox on your own machine.**

`gr8 COMMAND` runs a command as if you had typed it, with your terminal, your
files and your desktop. The command can write only the directory you started
it in, and reach only the hosts you allow. It never holds your real
credentials, and you can undo what it changed.

## Get started

gr8 runs on Linux. Install the RPM or DEB from the
[latest release](https://github.com/atgreen/gr8/releases), with the gr8s
package it depends on from the [gr8s releases](https://github.com/atgreen/gr8s/releases),
then run gr8 in a project:

```console
$ sudo dnf install ./gr8-*.rpm ./gr8s-*.rpm   # or: sudo apt install ./gr8_*.deb ./gr8s_*.deb
$ cd ~/my-project
$ gr8 claude
gr8: making this machine a gr8s node: sudo systemctl enable --now gr8s-server
gr8: waiting for this machine's node to be Ready
gr8: ready; your kubeconfig is /home/you/.config/gr8/kubeconfig
```

The first run sets up the machine once, and gives you a credential of your
own. You do not need Docker, kubectl or a container runtime. Claude Code's
sign-in hosts are allowed from the start. When the agent reaches for any other
host, gr8 asks you: allow it once, always, or never.

```console
$ gr8 --allow '*.github.com' claude      # also allow GitHub for this run
$ gr8 --publish 5173 npm run dev         # its dev server on your 127.0.0.1:5173
$ gr8 --hide .env claude                 # it sees .env empty
$ gr8 --undo                             # put back what the last run changed
$ gr8 --history                          # what each run reached, was refused and changed
```

## What the sandbox does

- **Files.** It reads the system and writes only the directory you started it
  in, under Landlock. Its `$HOME` is private and holds only what it is
  granted, plus the language toolchains you installed there, read-only. Files
  that would run code later on your machine, such as git hooks, `.git/config`,
  `.vscode` and `.envrc`, are read-only to it, and you can undo every run.
- **Network by name.** Its DNS answers only the hostnames a policy allows, and
  every connection goes through an egress proxy that admits it by the name it
  asked for. Everything else is denied: raw addresses, IPv6, the LAN and the
  local API. A rule can narrow a host to the programs that may reach it, so
  `gh` may reach api.github.com and `curl` may not.
- **Every request seen.** The proxy terminates TLS with a local CA that only
  the sandbox trusts, and records each DNS answer, connection and request.
- **No real credentials.** The command holds stand-ins. The proxy writes the
  real API key or token into requests to the host it belongs to, and refuses a
  stand-in sent anywhere else. `gr8 --login NAME` moves a tool's OAuth login out
  of the sandbox's reach.
- **A desktop.** It gets your Wayland display, audio and GPU (never X11 or the
  D-Bus session bus), and a share of CPU and memory with a ceiling.

See [docs/gr8.md](docs/gr8.md) for policies, profiles and every option.

## Built on gr8s

gr8 runs each command on [gr8s](https://github.com/atgreen/gr8s), a
Kubernetes-compatible runtime in one binary, which it installs and starts for
you. You never need to touch it. If you want to, it is all there: `kubectl`
works against it, the gr8s dashboard shows every sandbox and its network
flows, and policies are ordinary Kubernetes-compatible objects. gr8 can also
run commands on a gr8s cluster you already have.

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

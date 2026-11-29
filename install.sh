#!/bin/sh
# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
#
# Install gr8, and the gr8s it runs on, from a GitHub release:
#
#   curl -fsSL https://raw.githubusercontent.com/atgreen/gr8/main/install.sh | sh
#
# It downloads the release's gr8 and gr8s packages for this machine (RPM or DEB),
# checks them against the release's SHA256SUMS and installs them with rpm or dpkg. Then it runs gr8 --setup as you, which starts gr8s and saves your
# gr8 credential, so your first gr8 run needn't. GR8_VERSION=v0.1.1 picks a release;
# the default is the newest, pre-releases included. GR8_NO_START=1 installs the
# packages alone.
set -eu

repository=atgreen/gr8
version=${GR8_VERSION:-}

say() { printf 'gr8 install: %s\n' "$*" >&2; }
fail() { say "$*"; exit 1; }

# Root for the install only, through sudo when we aren't.
if [ "$(id -u)" -eq 0 ]; then
  as_root=
elif command -v sudo >/dev/null 2>&1; then
  as_root=sudo
else
  fail "run as root, or install sudo"
fi

# fetch_package shows a progress bar on a terminal: the packages are most of the
# install's time.
if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
  fetch_text() { curl -fsSL --retry 3 "$1"; }
  if [ -t 2 ]; then
    fetch_package() { curl -fL --retry 3 --progress-bar -o "$2" "$1"; }
  else
    fetch_package() { fetch "$@"; }
  fi
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
  fetch_text() { wget -q -O - "$1"; }
  if [ -t 2 ]; then
    fetch_package() { wget -q --show-progress -O "$2" "$1"; }
  else
    fetch_package() { fetch "$@"; }
  fi
else
  fail "needs curl or wget"
fi

[ "$(uname -s)" = Linux ] || fail "gr8 runs on Linux only"

# The kernel gr8s's dataplane and gr8's sandbox need: TCX eBPF (6.6) and Landlock.
release=$(uname -r)
major=${release%%.*}
minor=${release#*.}
minor=${minor%%[!0-9]*}
if [ "$major" -lt 6 ] || { [ "$major" -eq 6 ] && [ "$minor" -lt 6 ]; }; then
  fail "Linux $release is too old: gr8 needs 6.6 or later"
fi
if [ -r /sys/kernel/security/lsm ] && ! grep -q landlock /sys/kernel/security/lsm; then
  fail "Landlock isn't enabled in this kernel (/sys/kernel/security/lsm); gr8 won't run commands unconfined"
fi

# What a clean install of gr8s can't share the machine with.
if [ -x /usr/local/bin/gr8s ]; then
  fail "/usr/local/bin/gr8s from gr8s's install.sh is here; remove it with gr8s-uninstall.sh first"
fi
for other in k3s k0s rke2-server rke2-agent microk8s.daemon-kubelite kubelet; do
  if systemctl is-active --quiet "$other" 2>/dev/null; then
    fail "$other is running: gr8s can't run beside another Kubernetes on this machine"
  fi
done

case $(uname -m) in
  x86_64 | amd64) rpm_arch=x86_64 deb_arch=amd64 ;;
  aarch64 | arm64) rpm_arch=aarch64 deb_arch=arm64 ;;
  *) fail "no gr8 packages for $(uname -m)" ;;
esac

# The system's own package database decides the format: Debian can carry an rpm
# command, for building packages.
if [ -d /var/lib/dpkg ] && command -v dpkg >/dev/null 2>&1; then
  format=deb
elif command -v rpm >/dev/null 2>&1; then
  format=rpm
else
  fail "needs rpm or dpkg"
fi

if [ -z "$version" ]; then
  # The newest release, pre-releases included, as /releases/latest would skip them.
  version=$(fetch_text "https://api.github.com/repos/$repository/releases?per_page=1" |
    sed -n 's/^[[:space:]]*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  [ -n "$version" ] || fail "couldn't find gr8's newest release on GitHub"
fi
case $version in
  v[0-9]*) ;;
  *) fail "GR8_VERSION must be a release tag such as v0.1.1, not $version" ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM
base="https://github.com/$repository/releases/download/$version"

say "installing gr8 $version ($format, $(uname -m))"
fetch "$base/SHA256SUMS" "$work/SHA256SUMS" || fail "couldn't download $base/SHA256SUMS"

# The release names its packages; take gr8's and gr8s's for this format and machine.
if [ "$format" = rpm ]; then
  pattern="\\.$rpm_arch\\.rpm\$"
else
  pattern="_$deb_arch\\.deb\$"
fi
packages=$(awk '{print $2}' "$work/SHA256SUMS" | sed 's/^\*//' | grep -E "^gr8s?[-_].*$pattern" || true)
for name in gr8 gr8s; do
  printf '%s\n' "$packages" | grep -Eq "^${name}[-_][0-9]" || fail "$version has no $name $format package for $(uname -m)"
done

for package in $packages; do
  say "downloading $package"
  fetch_package "$base/$package" "$work/$package" || fail "couldn't download $package"
done
(
  cd "$work"
  for package in $packages; do
    grep -E "^[0-9a-f]{64}[[:space:]]+\\*?$package\$" SHA256SUMS
  done | sha256sum -c --quiet -
) || fail "a package doesn't match $version's SHA256SUMS"

files=
for package in $packages; do files="$files $work/$package"; done
# gr8 needs only gr8s, which needs nothing, so rpm or dpkg installs the pair with no
# repository metadata to fetch. Should a release need more, the package manager
# fetches it.
# shellcheck disable=SC2086 # the package paths
if [ "$format" = rpm ]; then
  if ! $as_root rpm -Uvh --replacepkgs $files; then
    if command -v dnf >/dev/null 2>&1; then $as_root dnf install -y $files
    elif command -v yum >/dev/null 2>&1; then $as_root yum install -y $files
    elif command -v zypper >/dev/null 2>&1; then $as_root zypper --non-interactive install --allow-unsigned-rpm $files
    else fail "rpm couldn't install gr8, and there is no dnf, yum or zypper to fetch what it needs"
    fi
  fi
elif ! $as_root dpkg -i $files; then
  $as_root apt-get update
  $as_root apt-get install -f -y
fi

say "gr8 $version is installed"

# Start gr8s and get this user's gr8 credential now, as gr8's first run would: gr8
# --setup starts gr8s-server with sudo and waits for this machine's node.
if [ "${GR8_NO_START:-}" = 1 ]; then
  say "GR8_NO_START is set: gr8s isn't started; gr8's first run starts it"
elif [ ! -d /run/systemd/system ]; then
  say "no systemd here, so gr8s isn't started"
elif [ "$(id -u)" -eq 0 ]; then
  # gr8's credential is a user's, never root's.
  say "gr8s isn't started: as the user who will run gr8, run: gr8 --setup"
else
  say "starting gr8s on this machine"
  gr8 --setup || fail "gr8s didn't start; see journalctl -u gr8s-server, and run gr8 --setup again"
fi

say "Start a sandboxed agent in your project:"
say "  cd ~/my-project && gr8 claude"

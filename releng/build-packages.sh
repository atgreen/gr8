#!/bin/sh
# SPDX-FileCopyrightText: 2026 Anthony Green
# SPDX-License-Identifier: Apache-2.0
#
# Build RPM and DEB packages from already-built release binaries.
#
# A tag v<x>.<y>.<z> becomes the upstream version <x>.<y>.<z> in both formats.
# The revision is the packaging revision alone: 1, bumped only for a
# packaging-only respin.
#   RPM:  gr8-<x>.<y>.<z>-1.<arch>.rpm
#   DEB:  gr8_<x>.<y>.<z>-1_<arch>.deb

set -eu

tag=${RELEASE_TAG:-v0.0.0}
binary_directory=${PKG_BINARY_DIRECTORY:-build/release}
output_directory=${PKG_OUTPUT_DIRECTORY:-build/release}
nfpm=${PKG_NFPM:-nfpm}

version=${tag#v}
case $tag in
  v*) ;;
  *)
    echo "build-packages: RELEASE_TAG must look like v0.1.0, got: $tag" >&2
    exit 2
    ;;
esac
case $version in
  *[!0-9.]*|''|.*|*.|*..*)
    echo "build-packages: malformed version in tag: $tag" >&2
    exit 2
    ;;
esac

# nfpm expands environment variables in scalar fields but not in content
# sources, so each architecture's binary is staged at the fixed path the
# configuration names.
stage_directory=build/package-stage
mkdir -p "$output_directory" "$stage_directory"
for architecture in amd64 arm64; do
  binary=$binary_directory/gr8-linux-$architecture
  if [ ! -f "$binary" ]; then
    echo "build-packages: missing release binary: $binary" >&2
    exit 2
  fi
  cp -f "$binary" "$stage_directory/gr8"
  export PKG_ARCH=$architecture
  export PKG_VERSION="$version"
  export PKG_RELEASE="${PKG_REVISION:-1}"

  "$nfpm" package -f releng/nfpm.yaml -p rpm -t "$output_directory"
  "$nfpm" package -f releng/nfpm.yaml -p deb -t "$output_directory"
done

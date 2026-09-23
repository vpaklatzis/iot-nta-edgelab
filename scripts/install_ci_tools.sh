#!/usr/bin/env bash
# Install the same checksum-verified Linux/x86_64 tools locally and in CI.
set -euo pipefail

if [[ $# -ne 1 || -z "$1" ]]; then
  printf 'Usage: bash scripts/install_ci_tools.sh DESTINATION\n' >&2
  exit 2
fi
if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
  printf 'This installer supports Linux x86_64 only. See docs/CI.md.\n' >&2
  exit 2
fi

destination=$1
mkdir -p "$destination"
destination=$(realpath "$destination")
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT

install_tool() {
  local repository=$1 version=$2 archive=$3 checksum=$4 executable=$5
  curl --fail --silent --show-error --location --retry 3 \
    --proto '=https' --tlsv1.2 \
    "https://github.com/$repository/releases/download/v$version/$archive" \
    --output "$temporary/$archive"
  printf '%s  %s\n' "$checksum" "$temporary/$archive" | sha256sum --check --status
  tar -xzf "$temporary/$archive" -C "$temporary" "$executable"
  install -m 0755 "$temporary/$executable" "$destination/$executable"
}

# Digests verified against the upstream release assets; update versions and
# digests together after reviewing the corresponding upstream release.
install_tool rhysd/actionlint 1.7.12 actionlint_1.7.12_linux_amd64.tar.gz \
  8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 actionlint
install_tool gitleaks/gitleaks 8.30.1 gitleaks_8.30.1_linux_x64.tar.gz \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks

printf 'Installed actionlint 1.7.12 and Gitleaks 8.30.1 in %s\n' "$destination"

#!/usr/bin/env bash
set -euo pipefail

pin=$(sed -n 's|^ *uses: baselabs/\.github/\.github/actions/hex-publish@\([0-9a-f]\{40\}\)$|\1|p' \
  .github/workflows/ci.yml)
[[ "$pin" =~ ^[0-9a-f]{40}$ ]]
version=$(curl -fsSL "https://raw.githubusercontent.com/baselabs/.github/$pin/.github/actions/hex-publish/hex-version")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
mix local.hex "$version" --force

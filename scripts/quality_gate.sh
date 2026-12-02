#!/usr/bin/env bash
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
export MIX_ENV=test
# These Mix commands run in sequence, so they can work around the build-lock self-wait.
# Remove when the Elixir pin moves to the first stable release carrying elixir-lang/elixir d3f4cc8.
export MIX_OS_CONCURRENCY_LOCK=0
base=$(git merge-base HEAD "${1:-${QUALITY_BASE:-origin/master}}")

run() {
  printf '+'
  printf ' %q' "$@"
  printf '\n'
  "$@"
}

edge() (
  cd examples/edge_agent
  run "$@"
)

run mix format --check-formatted
edge mix format --check-formatted

run scripts/toolchain.sh --self-test
pins=$(scripts/toolchain.sh)
elixir=$(sed -n 's/^elixir=//p' <<< "$pins")
otp=$(sed -n 's/^otp=//p' <<< "$pins")
run scripts/toolchain.sh --installed "elixir=$elixir" "erlang=$otp"
run bash scripts/install_ci_hex.sh
run mix run --no-compile --no-deps-check --no-start scripts/check_package_declaration.exs

check_lock() {
  run mix deps.get --check-locked >&2 &&
    run mix deps.unlock --check-unused >&2 &&
    mix run --no-compile --no-deps-check --no-start -r "$1" \
      -e 'IO.puts(BoundedAuthorityReportAdapter.ProtocolDependency.identity!())'
}

library_protocol=$(check_lock scripts/protocol_dependency.exs)
example_protocol=$(cd examples/edge_agent && check_lock ../../scripts/protocol_dependency.exs)
if [[ "$library_protocol" != hex:* || "$library_protocol" != "$example_protocol" ]]; then
  echo 'The library and example must resolve the same Hex protocol release.' >&2
  exit 1
fi

lint_and_audit() {
  run mix deps.compile credo mix_audit --include-children
  run mix 'do' loadpaths --no-deps-check + credo --strict + deps.audit
  run mix hex.audit
}

lint_and_audit
(cd examples/edge_agent && lint_and_audit)
run mix privacy.hooks
actionlint_version=$(actionlint -version)
[[ "${actionlint_version%%$'\n'*}" == 1.7.12 ]]
gitleaks_version=$(gitleaks version)
[[ "$gitleaks_version" == 8.30.1 ]]
run actionlint

# Scan candidate commits and tracked working edits. Scanner output can contain input text.
printf '%s\n' '+ Scan candidate commits and tracked edits for secrets'
{
  git --no-replace-objects log --format= --full-history --diff-merges=separate \
    --no-color --no-ext-diff --no-textconv --no-renames -p -U0 "$base..HEAD" -- &&
  git --no-replace-objects diff --cached --no-color --no-ext-diff --no-textconv --no-renames -U0 HEAD -- &&
  git --no-replace-objects diff --no-color --no-ext-diff --no-textconv --no-renames -U0 --
} | gitleaks stdin --redact=100 --no-banner >/dev/null 2>&1 || {
  echo 'Secret scan failed. Check the candidate edits and the installed Gitleaks binary.' >&2
  exit 1
}

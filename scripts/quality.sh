#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )); then
  echo 'usage: mix ci [BASE_REF]' >&2
  exit 2
fi

cd "$(git rev-parse --show-toplevel)"
base=$(git merge-base HEAD "${1:-origin/master}")
export QUALITY_BASE="$base"
python3 scripts/covering_parity.py gate

changed=$(mktemp)
trap 'rm -f -- "$changed"' EXIT
git diff --name-only --no-renames -z "$base" -- > "$changed"
git ls-files --others --exclude-standard -z >> "$changed"

library=0 docs=0 package=0 example=0 notebooks=0 coverage=0
tests=()
while IFS= read -r -d '' file; do
  case "$file" in
    examples/edge_agent/*)
      example=1
      # The library suite reads the example when checking dependency and docs contracts.
      library=1
      ;;
    scripts/check_livebooks.exs|scripts/notebook_support.exs|documentation/tutorials/notebooks/*)
      notebooks=1 docs=1 package=1 library=1
      ;;
    scripts/check_doc_links.py|documentation/*|*.md|site/*|examples/files/*|LICENSE|NOTICE)
      docs=1 package=1 library=1
      ;;
    scripts/check_package.exs|scripts/check_package_declaration.exs|scripts/check_reproducible.exs)
      package=1
      ;;
    test/*_test.exs)
      if [[ -f "$file" ]]; then
        tests+=("$file")
      else
        library=1
      fi
      ;;
    test/*)
      library=1 coverage=1 example=1
      ;;
    *)
      # Shared source, CI and build configuration can affect every proof.
      library=1 docs=1 package=1 example=1 notebooks=1 coverage=1
      ;;
  esac
done < "$changed"

export MIX_ENV=test BARA_TEST_PROGRESS=1
# These Mix commands run in sequence, so they can work around the build-lock self-wait.
# Remove when the Elixir pin moves to the first stable release carrying elixir-lang/elixir d3f4cc8.
export MIX_OS_CONCURRENCY_LOCK=0

if [[ "$library" == 1 ]]; then
  mix compile --warnings-as-errors
  if [[ "$coverage" == 1 ]]; then
    mix test --cover
    mix dialyzer
  else
    mix test
  fi
elif (( ${#tests[@]} > 0 )); then
  mix test "${tests[@]}"
fi

if [[ "$docs" == 1 ]]; then
  mix docs --warnings-as-errors
  python3 scripts/check_doc_links.py doc
fi
if [[ "$package" == 1 ]]; then
  mix run --no-start scripts/check_package.exs
  mix run --no-start scripts/check_reproducible.exs
fi
if [[ "$example" == 1 ]]; then
  (
    cd examples/edge_agent
    mix compile --warnings-as-errors
    mix test
  )
fi
if [[ "$notebooks" == 1 ]]; then
  elixir scripts/check_livebooks.exs --local
fi

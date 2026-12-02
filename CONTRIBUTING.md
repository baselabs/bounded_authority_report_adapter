# Contributing

Use this guide to prepare changes to the adapter, its examples and its documentation.
Preserve the [signing boundary](documentation/topics/concepts/signing-boundary.md).
Runtime changes keep private keys in caller custody and use closed, value-free errors
and telemetry.

## Toolchains and dependencies

See [Compatibility](documentation/topics/reference/compatibility.md) for the supported
toolchains and dependency roles. CI reads the exact toolchains from `.tool-versions`
through `scripts/toolchain.sh`. The matrix uses its `beam_lanes` output and setup checks
the installed versions with `--installed`.

The library and `examples/edge_agent` are separate Mix projects. Transport dependencies
belong to the example. The boundary checks are
`test/bounded_authority_report_adapter/dependency_direction_test.exs` and
`test/bounded_authority_report_adapter/protocol_private_api_test.exs`. Call documented
protocol APIs. When changing the protocol requirement, check `scripts/check-bap-drift.sh`
and update both locks, migration notes, examples and tests together.

## Qualification

A maintainer pushes a candidate to a `kci/<sha>` branch. GitHub Actions runs every gate
and the `qualified` job must pass before the maintainer advances `master` to that commit.
Builds, tests and documentation generation run in that GitHub qualification.
Contributors prepare signed commits by named path and run source or Git checks while editing.

Use `mix ci [BASE_REF]` as the covering command in the GitHub qualification environment.
It runs the same edit checks as the `gate` job, then selects proofs from changes since
the merge base of `BASE_REF`, which defaults to `origin/master`. Stage new package files
before running it so the package declaration check can see them. The [covering declaration]
lists the shared gate and CI-only steps.

[covering declaration]:
  https://github.com/baselabs/bounded_authority_report_adapter/blob/master/.github/covering.toml

Qualification applies the full proof set on the supported BEAM lanes. It prepares one
test build per lane, runs two ExUnit partitions and checks each lane's coverage floor
from both exports. The final verdict also requires the checked release archives and
their attestation.

The reproducibility check requires the Hex version in `.github/actions/hex-publish/hex-version`
in [baselabs/.github](https://github.com/baselabs/.github), at the commit pinned by the
`hex-qualification` job. The check fetches that pin and compares it with the installed
Hex version. Qualification requires two cache-isolated builds to produce identical archives.

The documentation suite discovers and executes Elixir fences recursively. HTTP samples
run in the example app, which supplies Plug. Notebooks generate their own keys, exercise
success and refusal, and record semantic outputs. Qualification runs notebooks against the
checkout. The publication workflow runs the same notebooks against the served Hex release.

Use real cryptography and existing integration tests. A changed public contract updates
typespecs, executed examples, errors and migration notes in the same change. Qualify
protocol interoperability against independent conformance cases and compare exact bytes
where the protocol requires them.

## Maintainer tasks

See [Maintainer checks](documentation/how-to/maintainer-checks.md) to install the
tracked hooks. Maintainers who operate the local confidential-identifier policy use that
guide to activate it and check what it covers.

Maintainers land qualified commits and handle publication and site deployment. Follow the
[release runbook](documentation/how-to/release.md) for the qualified commit.
Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Contributions and license

Contributions are licensed under Apache-2.0 as section 5 of the license describes.
Each commit carries a Developer Certificate of Origin sign-off (`git commit -s`).
See [IPR.md](IPR.md). Follow the [code of conduct](CODE_OF_CONDUCT.md).

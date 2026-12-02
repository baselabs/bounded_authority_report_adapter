# Contributor agent instructions

Read the [README](README.md), [Contributing](CONTRIBUTING.md) and the
[framework integration guide](documentation/how-to/framework-integration.md) before changing
this package. Use [CHANGELOG](CHANGELOG.md) for release status, [Compatibility](documentation/topics/reference/compatibility.md)
for supported dependencies, and [Usage rules](usage-rules.md) for consumer integration rules.

This is a public, provider-neutral signer. The protocol dependency owns canonical signing
inputs and pure verification. The caller owns custody, issuer policy, trusted keys,
authorization, revocation, replay and execution. Keep private keys out of handle terms.
Use only documented protocol functions. Keep transport dependencies in the example app.
Update executed examples and documentation with contract changes.

## Build and test

Commit named paths with a Developer Certificate of Origin sign-off. A maintainer lands
the commit through GitHub qualification on `kci/<sha>`. The `qualified` job must pass
before `master` moves to that commit.

- Run builds, tests and documentation generation only in GitHub qualification. Use source
  reads, Git and static checks that compile nothing when preparing a change.
- The covering command is `mix ci [BASE_REF]` in the GitHub qualification environment.
  It runs `bash scripts/quality_gate.sh`, the same command as the `gate` job, then
  selects proofs for changes since the merge base of `BASE_REF` (default `origin/master`).
  It includes staged, unstaged and untracked paths. Stage new package files so the gate
  can compare the tracked package tree with the Hex declaration.
- Use `scripts/toolchain.sh` to read the BEAM pins. The gate needs Actionlint 1.7.12 and
  Gitleaks 8.30.1 on `PATH`. GitHub qualification provisions those tools and verifies
  their release archive checksums.
- Maintainers own pushes, landing, tagging, publication and deployment. Contributors and
  agents do none of those as part of preparing a change.
- Keep secrets out of source, tool output and commits. Use real services for verification.

### CI-only qualification checks

| Job or step | Reason |
| --- | --- |
| `gate` checkout, tool provisioning and matrix output | Actions supplies complete Git history, pinned tools and the three BEAM lanes. Both entry points run the same edit checks. |
| `compatibility-build`, `compatibility` and `coverage` | Each supported BEAM lane compiles once for the shard handoff. Two native ExUnit shards export raw coverage and a separate job enforces the floor using both exports from that lane. Covering uses the pinned lane and runs the floor with the full suite when shared code can affect coverage. |
| `dialyzer`, `library-artifacts`, `example` and `livebooks-local` outside their covering scopes | Qualification always runs all proofs and exercises the supported lanes. Covering runs the proofs affected by the edit. |
| `hex-qualification` and the archive checks and SBOM in `package` | The pinned Hex action builds the release archives. The package job checks the exact archives from the same run and uploads the checked package and SBOM. |
| `attest` | The reusable workflow signs the checked package and SBOM using GitHub workload identity after all quality proofs pass. |
| `qualified` | Actions supplies every prerequisite job's result to the final verdict. |
| Publication and Pages | Maintainers dispatch the release or site checks. Published Livebooks exercise the exact served Hex release. |

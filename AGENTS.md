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
- Use `scripts/toolchain.sh` to read the CI toolchains and verify installed versions.
- Qualification runs formatting, compilation, lint, test coverage, Dialyzer, docs and
  link checks, dependency audits, package and reproducibility checks, the example app
  and local Livebooks. The release workflow also tests the published Livebooks.
- Maintainers own pushes, landing, tagging, publication and deployment. Contributors and
  agents do none of those as part of preparing a change.
- Keep secrets out of source, tool output and commits. Use real services for verification.

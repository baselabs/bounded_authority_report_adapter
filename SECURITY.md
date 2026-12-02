# Security policy

Use this policy to report a vulnerability or check the provenance of a released archive.
See [Compatibility](documentation/topics/reference/compatibility.md) for supported releases
and known advisories. The [security model](documentation/topics/concepts/security.md)
describes the signing and verification guarantees maintainers use to evaluate reports.

## Reporting a vulnerability

Report privately through GitHub: open the repository's
[Security tab](https://github.com/baselabs/bounded_authority_report_adapter/security) and
choose **Report a vulnerability**, or go straight to
[the private report form](https://github.com/baselabs/bounded_authority_report_adapter/security/advisories/new)
(you need to be signed in to GitHub).

Only you and the maintainers see the report. Do not open a public issue containing an exploit, credential, private key, or unreleased
vulnerability detail.

A report should include:

- the affected version or commit;
- the violated property, in your own words;
- a minimal, VALUE-FREE reproduction (no real keys, no production report content);
- the expected security outcome.

## Verifying a release (supply-chain provenance)

For releases published using workload identity, the `kci/<sha>` run builds and checks
the Hex package and HTML docs archives. It records the package checksum and calls the
reusable supply-chain workflow for build-provenance and CycloneDX SBOM attestations.
Publication verifies the qualified package attestation before upload.

Read-back compares
the served archives byte for byte and checks that the docs' `release.json` names the exact
release commit. The release operator tags that commit and attaches the archives,
`SHA256SUMS` and `release.cdx.json` to the GitHub release
`baselabs_bounded_authority_report_adapter-v<version>`.

Set `version` to the release version and `commit` to the full commit identified by the
release tag. Run these commands in a directory for the downloaded archives.

```sh
version=VERSION
commit=FULL_COMMIT_SHA

gh release download "baselabs_bounded_authority_report_adapter-v${version}" \
  --repo baselabs/bounded_authority_report_adapter \
  --pattern '*.tar' --pattern '*-docs.tar.gz' --pattern SHA256SUMS --pattern '*.cdx.json'
sha256sum -c SHA256SUMS

gh attestation verify "bounded_authority_report_adapter-${version}.tar" \
  --repo baselabs/bounded_authority_report_adapter \
  --signer-workflow baselabs/bounded_authority_report_adapter/.github/workflows/supply-chain.yml \
  --source-digest "$commit" --deny-self-hosted-runners

curl -fsS "https://hex.pm/api/packages/bounded_authority_report_adapter/releases/${version}" \
  | jq -er .checksum
```

Compare the checksum returned by Hex with the package archive's entry in `SHA256SUMS`.

## Acknowledgment

We will acknowledge reports within 7 days and send status updates at least weekly until
resolution, coordinating disclosure through the private advisory. This is a best-effort
cadence from a small maintainer team, not a contractual SLA: urgent disclosures are
handled faster when marked as such.

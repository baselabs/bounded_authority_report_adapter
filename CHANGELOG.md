# Changelog

All notable changes to `bounded_authority_report_adapter` are documented here. See
[Upgrading](documentation/how-to/upgrading.md) for what a caller must change.

## [2.2.0]: 2027-01-02

Existing functions, results and signed bytes are unchanged.

### Added

- Require an ES256 issuer role attestation before signing a contract-major-3 grant with
  `BoundedAuthorityReportAdapter.V3.sign_attested_grant/3`.

### Changed

- Require `bounded_authority_protocol` `~> 2.3`.

## [2.1.0]: 2026-12-31

This release adds signers for contract-major 2 and for the profiles of protocol 2.1.0. The existing
functions, results and signed bytes are unchanged.

### Added

- Sign contract-major-2 grants, proofs, anchors and key transitions with
  `BoundedAuthorityReportAdapter.V2`. Its grants can limit a number.
- Sign grants for offline use with `sign_offline_grant/3`, and pass a smaller share of a grant to
  another holder with `sign_delegated_grant/3`.
- Sign spending limits with `sign_budget_assertion/3` and `sign_budget_window/3`. See
  [Offline use, delegation and budgets](documentation/how-to/offline-delegation-and-budgets.md).
- Sign a proof over a file or message with `sign_detached_artifact/3`, and over a query with
  `sign_query_projection/3`.
- Sign an HTTP response with `sign_signed_response/3`, and the last entry of an Agent Blueprint
  Protocol federation envelope with `sign_terminal_receipt/3`. See
  [Files, queries and responses](documentation/how-to/files-queries-and-responses.md).
- Sign Agent Client Protocol permission answers, session starts and enforcement statements with
  `sign_permission_answer/3`, `sign_session_proof/3` and `sign_enforcement_acknowledgment/3`. See
  [Sign for the Agent Client Protocol](documentation/how-to/sign-agent-client-protocol.md).
- Add nine custody purposes, eleven telemetry objects and four error atoms for these functions. A key
  version signs a new object only when your custodian allows its purpose.
- Check a handle for contract-major 2 with `--major 2` in the doctor.
- Add notebooks for offline use, delegation and budgets, for files, queries and responses, and for
  the Agent Client Protocol.

### Changed

- Require `bounded_authority_protocol` `~> 2.1`.

## [2.0.0]: 2026-12-01

### Breaking changes

- Require `bounded_authority_protocol` `~> 2.0`.
- Custody implements `key_snapshot/1` and `sign/3`. Every signing path uses one immutable
  key version and checks its allowed purpose against the exact wire bytes. See the
  [custodian migration](documentation/how-to/upgrading.md#upgrading-to-version-2).
- `bap-action-approval/1` is produced only by `sign_action_approval/3` on either suite.
- The doctor's live check signs only with `:diagnostic_probe` and checks refusal under
  a real signing purpose. Failed checks produce fatal findings.

### Changed

- Refuse to sign a report when the holder key differs from the grant, the proof's issue time is
  outside the grant window, the grant does not name the operation (`:operation_mismatch`) or the
  arguments do not satisfy its selectors (`:selector_mismatch`). These checks run before custody
  signs.

## [1.5.1]: 2026-11-28

### Fixed

- Return `:invalid_action_approval` for malformed action approval record fields and
  bounds options on both suites. Protocol value and limit violations still return
  `{:producer_error, :invalid}`.

## [1.5.0]: 2026-11-28

### Added

- Sign ES256 content assertions, and action approvals with Ed25519 and ES256. The new entry
  points use `key_snapshot/1` to capture an immutable signing reference.

### Changed

- Require a torsion-free public key for Ed25519 action approval signing, as the protocol verifier
  does.
- Require protocol 1.5.0 or a later 1.x release.

## [1.4.0]: 2026-11-27

### Changed

- The GitHub release carries the package and documentation archives, checksums and a CycloneDX
  SBOM. See [Verify a release](SECURITY.md#verifying-a-release-supply-chain-provenance).
- Doctor findings use clearer text. Their fatal or advisory classification is unchanged.

## [1.0.1]: 2026-11-18

The public API and signed bytes are unchanged.

### Changed

- Reorganize the guides and add seven notebooks.
- Document every public type and every signing result.

### Fixed

- Correct the guides on issuer roles, key custody, return shapes and replay by a first arrival.

## [1.0.0]: 2026-11-10

The [stability contract](documentation/how-to/upgrading.md#stability-contract) takes effect.

### Added

- `public_key_thumbprint/1` returns the raw RFC 7638 thumbprint of a 32-byte Ed25519 key or a
  65-byte P-256 point.
- Recipes for ES256 custody, selectors, attested issuer roles, key rotation and a custody alarm.

### Changed

- Require `bounded_authority_protocol` `~> 1.0`. Its producers refuse a float-tagged whole number
  in a selector value, so pass whole numbers as `{:integer, n}`.
- `:role_attestation` refuses a key other than `:compact`, `:attestor` and `:now`. Before, a
  misspelled `:now` evaluated the attestation at the current time.
- The telemetry emitter functions are internal. Attach a handler to the events instead.

## [0.12.0]: 2026-10-31

### Changed

- Require `bounded_authority_protocol` `~> 0.9.1`, whose producers refuse non-canonical input.
  The signing functions and wire formats are unchanged.

## [0.11.0]: 2026-10-29

Options that were silently ignored now apply or are refused.

### Breaking changes

- **Keyword-list options now apply.** Before, most entry points ignored options given as a
  keyword list, so `sign_report(report, handle, issued_at: t)` signed at the current time.
- **An unknown option key is refused** with the entry point's input error, as is a struct or a
  value of the wrong kind. Before, a misspelled `:role_attestation` signed without the check.
- **`nil` and other non-map options are refused.** Pass `%{}` or omit the argument.

### Changed

- The protocol requirement is a range, `~> 0.8.0`, so an application can choose a patch release.

### Fixed

- Telemetry reports `:invalid_role_attestation` as its own result class. It was reported as
  `:signing_failed`.

## [0.10.0]: 2026-10-13

Security release. See
[GHSA-q9hh-mwwh-6cg6](https://github.com/baselabs/bounded_authority_report_adapter/security/advisories/GHSA-q9hh-mwwh-6cg6).

### Security

- Every Ed25519 entry point refuses a small-order, non-canonical or off-curve public key with
  `:invalid_key_handle` before it calls the key to sign.
- The check of each new signature uses the protocol's strict Ed25519 rule. A signature that the rule
  refuses is `:signing_failed`.

## [0.9.1]: 2026-09-28

- Correct the README in the package. The code is unchanged.

## [0.9.0]: 2026-09-28

- Add `sign_content_assertion/3`, the `:invalid_content_assertion` error and the
  `:content_assertion` telemetry object. Require protocol 0.7.0.

## [0.8.2]: 2026-09-24

- Correct the install version and links in the packaged guides. The code is unchanged.

## [0.8.1]: 2026-09-23

- Correct the install version in the packaged tutorial. The code is unchanged.

## [0.8.0]: 2026-09-23

- Add the optional `:role_attestation` check to `sign_grant/3` and the
  `:invalid_role_attestation` error. Require protocol 0.6.0.

## [0.7.0]: 2026-09-22

- Add `BoundedAuthorityReportAdapter.V3`, which signs with ES256 and P-256 keys, and `--major` in
  the doctor. Require protocol 0.5.1.
- `sign_report/3` and `sign_local_loopback_report/3` refuse a grant of another contract-major with
  `:invalid_report`.

## [0.6.3]: 2026-09-17

- Require protocol 0.4.1, a documentation and tooling release.

## [0.6.2]: 2026-09-17

- Maintenance release. The signing functions and wire formats are unchanged.

## [0.6.1]: 2026-09-16

- Maintenance release. The signing functions and wire formats are unchanged.

## [0.6.0]: 2026-09-14

- Require protocol 0.4.0. The signing functions and wire formats are unchanged.

## [0.5.0]: 2026-08-31

- Add `sign_local_loopback_report/3` for listeners on the same machine. Require protocol 0.3.0.

## [0.4.0]: 2026-08-27

- Require protocol 0.2.0. The signing functions and wire formats are unchanged.

## [0.3.0]: 2026-08-26

- Add signing telemetry, the install task, the doctor and the guides.

## [0.2.1]: 2026-08-20

- Correct the README links on Hex. The code is unchanged.

## [0.2.0]: 2026-08-20

- First Hex release: sign holder proofs, grants, boundary anchors and key transitions with Ed25519
  keys that your custodian holds.

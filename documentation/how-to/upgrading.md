# Upgrading

Use this guide to update an existing adapter integration. Follow the steps for the release
boundaries you cross. See [Compatibility](../topics/reference/compatibility.md) for current
requirements and [CHANGELOG](../../CHANGELOG.md) for the release history.

## Upgrading to 2.2

Set the adapter dependency to `~> 2.2`. If your app declares the protocol directly,
use a requirement that admits the [supported protocol range](../topics/reference/compatibility.md).
Update your lock with `mix deps.update bounded_authority_report_adapter bounded_authority_protocol`.

## Upgrading to 2.1

Set the adapter dependency to `~> 2.1` and run
`mix deps.update bounded_authority_report_adapter bounded_authority_protocol`. This release needs
protocol 2.1.0 or a later 2.x release. If your app declares the protocol directly, make sure that its
requirement admits 2.1.0.

Existing calls, results and signed bytes are unchanged. Your key handles keep working. To use a new
signing function:

1. Add its purpose to the key versions that may sign it. The
   [purpose table](../topics/concepts/key-custody.md#signing-purposes) lists each one. Until then the
   function returns `{:error, :invalid_key_handle}`.
2. If your custodian classifies messages with its own code, teach it the new message types and the
   one unencoded payload that a terminal receipt uses. `Custody.purpose/1` already knows them.
3. If you match telemetry objects exactly, add the new ones from the
   [telemetry reference](../topics/reference/telemetry.md#the-closed-axes).
4. Run the doctor with `--major 2` for a key that signs contract-major-2 objects.

## Upgrading to version 2

Report signing returns `:holder_key_mismatch` when the handle's key differs from the
grant's holder and `:grant_window_mismatch` when the proof's issue time is outside
`[nbf, exp)`. It returns `:operation_mismatch` when the grant does not name the report's
operation and `:selector_mismatch` when the arguments do not satisfy that operation's
selectors. Handle all four errors as invalid input. For offline signing, set
`:issued_at` to the intended issue time and use a grant valid at that time.

If your app declares the protocol directly, align that requirement with
[Compatibility](../topics/reference/compatibility.md). Review the protocol migration
notes for the content assertion succession change.

Set the adapter dependency to `~> 2.0` and update the lock. Migrate each custodian module
before enabling the new package.

1. Replace `public_key/1`, `thumbprint/1`, `key_identity/1` and `signing_identity/1` with
   the required `key_snapshot/1`. Return `{:ok, {key_id, public_key, purposes, reference}}`
   from one provider version. With a 1.5 snapshot, add the version's purpose list before
   the reference. Use `public_key_thumbprint/1` on the public key when needed.
2. Replace `sign/2` with `sign(purpose, message, reference)`. Resolve the exact version,
   verify its allowed purpose list and require `Custody.purpose(message) == {:ok, purpose}`
   before using the key. Refuse if the referenced version is unavailable. Use an opaque
   reference and keep private bytes in custody.
3. Configure the purposes at custody. Migrate issuer keys to `:grant` and holder keys to
   `:holder_proof` or `:loopback_proof` as appropriate. Grant purpose approval alone
   carries no independent issuer trust. Ed25519 grant signing still supports the optional
   independently trusted role attestation.
4. Use `sign_action_approval/3` for `bap-action-approval/1` on both suites. The ordinary
   content assertion signers return `{:error, :invalid_content_assertion}` for this profile.
5. Run the doctor against the production handle. `--live` makes signing calls only if
   the version allows `:diagnostic_probe`. A bad probe signature or a failure to
   explicitly refuse relabeled bytes is fatal.

The [custody guide](../topics/concepts/key-custody.md#signing-purposes) lists the purposes and the
language-neutral signing rule. The protocol credential bytes are unchanged.

## Upgrading to 1.x

Update one release line at a time and run your integration checks between steps. From 1.0.0 the
[stability contract](#stability-contract) applies.

- **1.5.1:** `sign_action_approval/3` returns `{:error, :invalid_action_approval}` for a malformed
  input map, record field or bounds option. Version 1.5.0 returned
  `{:error, {:producer_error, :invalid}}` for some of them. Protocol value and limit violations still
  do.
- **1.5.0:** Action approvals and ES256 content assertions need `key_snapshot/1`. Ed25519 approval
  signing refuses a public key outside the prime-order subgroup with
  `{:error, :invalid_key_handle}`.
- **1.0.0:** A grant with a float-tagged whole number in a selector value, such as `{:float, 2.0}`, is
  refused with `{:producer_error, :invalid}`. Use `{:integer, 2}`.
- **1.0.0:** `:role_attestation` accepts only `:compact`, `:attestor` and `:now`. Any other key returns
  `{:error, :invalid_role_attestation}`.
- **1.0.0:** The telemetry emitter functions are internal. Attach a handler to the events instead.

## 0.11.0: options are checked

### Breaking changes

- **Keyword-list options now apply.** Before, every entry point except
  `sign_content_assertion/3` ignored a keyword list (only the `:role_attestation` option
  of the two `sign_grant/3` functions was read from one), so
  `sign_report(report, handle, issued_at: t)` signed with the current time instead of `t`.
  Now a keyword list is the same call as the equivalent map on every entry point, nested
  `:bounds` and `:role_attestation` values included, and `sign_content_assertion/3`
  accepts one (it used to refuse it). If you pass options as a keyword list, check that
  you meant them: they now take effect.
- **Unknown option keys and invalid option values are refused.** Each entry point accepts
  only the option keys its documentation lists. An unknown key (a misspelling such as
  `role_attestaton:`, or a string key like `%{"issued_at" => t}`), a struct, or a present
  value of the wrong kind (`proof_id: nil`, `issued_at: "now"`, `bounds: :maximum`) now
  returns the entry point's input error (`:invalid_report`, `:invalid_anchor`,
  `:invalid_grant`, `:invalid_transition` or `:invalid_content_assertion`) before calling
  the key handle. Before, it was ignored. Fix the key or the value.
- **`nil` and other non-map options are refused.** Before, `nil`, an atom, a number, a
  tuple or a binary in the options position was silently replaced by the defaults (only
  `sign_content_assertion/3` refused it). Now every entry point returns its input error.
  A caller passing `nil` explicitly, for example `sign_report(report, handle, nil)`, now
  gets an error. Pass `%{}` or omit the argument to use the defaults.

### Telemetry gains one result class

A `sign_grant/3` refused with `:invalid_role_attestation` used to be reported with the
`:signing_failed` result class, the custody alarm. It now reports
`:invalid_role_attestation`. If a handler or alert matches the result classes exactly, add
the new one; a `:signing_failed` alert stops firing for role-attestation refusals.

## Before 0.11.0

Releases before 0.11.0 required one exact protocol version. Remove any override that holds the
protocol back, then update both packages together. These changes can affect your code:

- **0.10.0:** A handle that presents a weak Ed25519 key gets `{:error, :invalid_key_handle}`. Weak keys
  are small-order points, non-canonical encodings and values that are not on the curve. Signature
  checks follow the same strict rule.
- **0.9.0:** Code that builds a full `BoundedAuthorityProtocol.V1.Bounds` struct needs the
  `content_bytes` field.
- **0.7.0:** `sign_report/3` and `sign_local_loopback_report/3` refuse a grant of another
  contract-major with `{:error, :invalid_report}` before signing.
- **0.7.0:** P-256 handles return the 65-byte uncompressed public key and a raw 64-byte signature.
  Convert DER in the handle.

## Stability contract

These are the public contracts. A breaking change to anything below
requires a major version:

- Every `sign_` function of `BoundedAuthorityReportAdapter`, `BoundedAuthorityReportAdapter.V2` and
  `BoundedAuthorityReportAdapter.V3`, with its input map, options and return shape. The
  [result table](../topics/reference/errors.md#public-function-result-contracts) and the typespecs
  state them.
- `BoundedAuthorityReportAdapter.public_key_thumbprint/1` and its return shape.
- `BoundedAuthorityReportAdapter.Custody.purpose/1` and the closed purpose set. A minor release may
  add a purpose with a new signing function.
- The closed error set of each function, including the fixed `{:producer_error, :invalid}` tuple.
  [Errors](../topics/reference/errors.md) lists them.
- The key-handle behavior requires `key_snapshot/1` and `sign/3`. The adapter
  calls them in the caller's process and the handle owns its timeout.
- The telemetry surface: the two event names
  (`[:bounded_authority_report_adapter, :sign, :start]` and `[..., :stop]`), their
  measurement keys (`count`, `duration`), the closed metadata (`object` on both,
  `result_class` on `:stop`, and no other key), and `Telemetry.objects/0` and
  `Telemetry.classes/0`. Adding a metadata key is breaking. A minor release may add an object with
  a new signing entry point, or a class with a new error, and says so in the CHANGELOG. The
  emitter functions are internal.
- The doctor's preflight helpers.
  `Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.check/3` and
  `Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.check/4` return a map with exactly two
  keys, `:fatals` and `:advisories`, each a list of strings. The three-argument form
  accepts either key suite. `Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.shape_report/3`
  returns a string for a valid key of the requested shape and `nil` otherwise. Match on
  the finding classification. The
  `mix bounded_authority_report_adapter.doctor` task's flags (`--handle`, `--ref`,
  `--live`, `--major`) and its exit status (non-zero when a fatal finding exists or an
  argument is invalid, zero otherwise) are frozen too.
- The dependency posture: the required runtime dependencies are the public protocol
  package and telemetry, with optional Igniter installer support. Adding a required
  runtime dependency outside that graph is breaking.

### Naming conventions

Use these conventions to identify signing surfaces and fields.

- **The package name.** `bounded_authority_report_adapter` signs the objects listed in the
  [signing boundary](../topics/concepts/signing-boundary.md#what-the-adapter-signs).
- **Contract-majors.** The top-level `BoundedAuthorityReportAdapter` module is the
  contract-major-1 surface (Ed25519 keys). `BoundedAuthorityReportAdapter.V2` is contract-major 2
  (Ed25519 keys and number limits) and `BoundedAuthorityReportAdapter.V3` is contract-major 3 (ES256,
  P-256 keys). Functions that belong to one profile, such as `sign_offline_grant/3`, are in the
  top-level module.
- **`sign_report/3`.** Takes the holder's report of one request and returns the envelope:
  the grant it was given and the proof it signs. `sign_local_loopback_report/3` is the
  local-loopback profile's sibling.
- **Input field names.** Inputs the adapter assembles itself use descriptive names
  (`issued_at`, `not_before`, `expires_at` on a grant). The content-assertion, budget and
  signed-response inputs are the protocol's payloads, so their fields keep the protocol's member
  names (`iat`, `nbf`, `exp`).

### Changes a minor release may make

The following may change without a major, each announced in the CHANGELOG:

- Security fixes, including ones that narrow behavior (a construct previously accepted
  that should never have been).
- Behavior-correcting fixes where the shipped behavior contradicts the documented
  contract.
- New compiler warnings or dialyzer findings.

### Wire formats

The wire formats this library produces are the protocol package's, frozen per its
contract-major discipline. An object signed by one version of this library verifies under the
protocol's rules for its wire profile. This library never invents or extends a wire format.

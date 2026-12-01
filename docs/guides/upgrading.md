# Upgrading

Per-version notes, newest first. For the protocol package's own release notes, see its
CHANGELOG; this page covers THIS library's releases.

## Upgrading to version 2

Report signing returns `:holder_key_mismatch` when the handle's key differs from the
grant's holder and `:grant_window_mismatch` when the proof's issue time is outside
`[nbf, exp)`. It returns `:operation_mismatch` when the grant does not name the report's
operation and `:selector_mismatch` when the arguments do not satisfy that operation's
selectors. Handle all four errors as invalid input. For offline signing, set
`:issued_at` to the intended issue time and use a grant valid at that time.

The adapter requires `bounded_authority_protocol` `~> 2.0`. If your app also declares
the protocol directly, set that requirement to `~> 2.0` and read the protocol's 2.0.0
migration notes for the content assertion succession change.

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
   explicitly refuse relabelled bytes is fatal.

The [custody guide](key-custody.md#signing-purposes) lists the purposes and the
language-neutral signing rule. The protocol credential bytes are unchanged.

## 1.5.1

Run `mix deps.update bounded_authority_report_adapter`; the `~> 1.5` requirement already
admits it. `sign_action_approval/3` on either suite now returns
`{:error, :invalid_action_approval}` for a malformed input map, record field or bounds
option, as the [errors guide](errors.md#action-approval-signing) documents. Version 1.5.0
returned `{:error, {:producer_error, :invalid}}` for some of these inputs. Protocol value
and limit violations still return `{:error, {:producer_error, :invalid}}`.

## 1.5.0

Set the adapter dependency to `~> 1.5` and run
`mix deps.update bounded_authority_report_adapter bounded_authority_protocol`. If your app
also declares the protocol directly, make sure that requirement admits protocol 1.5.0 or
a later 1.x release.

Use `key_snapshot/1` on handles for either suite's `sign_action_approval/3` and for
`BoundedAuthorityReportAdapter.V3.sign_content_assertion/3`. Return the key ID, public key
and immutable signing reference in one call. Ed25519 action approval signing rejects a
public key outside the prime-order subgroup as `{:error, :invalid_key_handle}` before
calling `sign/2`. See the [key custody guide](key-custody.md) for the handle contract.

## 1.4.0

Set the adapter dependency to `~> 1.4` and run `mix deps.update bounded_authority_report_adapter`.
The [release verification instructions](../../SECURITY.md#verifying-a-release-supply-chain-provenance)
show how to check the archives and their source commit. Some doctor messages have been
reworded. Use the fatal or advisory classification when deciding how to act on a finding.

## 1.0.0: the stability contract takes effect

Use `{:bounded_authority_report_adapter, "~> 1.0"}`. The protocol requirement is now `~> 1.0`;
run `mix deps.update bounded_authority_report_adapter bounded_authority_protocol`. From 1.0.0 the
[stability contract](#stability-contract) below is in force.

What a caller may need to change:

- **Whole numbers in selector values are integers.** Protocol 1.0 carries erratum 6: a grant
  whose selector value holds a float-tagged whole number (`{:float, 2.0}`, at any depth or in a
  range bound) is refused with `{:producer_error, :invalid}` before `sign/2` is called. Pass
  `{:integer, 2}` instead. Floats with a fractional part are unchanged.
- **`:role_attestation` refuses unknown keys.** Only `:compact`, `:attestor` and `:now` are
  accepted; anything else returns `{:error, :invalid_role_attestation}`. A misspelled `:now` was
  previously ignored, so the attestation was evaluated at the current time.
- **The telemetry emitters are internal.** `Telemetry.sign_span/2`, `Telemetry.emit_start/1`
  and `Telemetry.emit_stop/3` are no longer documented. If you called one, attach a handler to the events
  instead; the event names, measurements and closed metadata are the contract.

New: `public_key_thumbprint/1` returns a key's raw RFC 7638 thumbprint in one call.

## 0.12.0: public notebook distribution

Use `{:bounded_authority_report_adapter, "~> 0.12.0"}`. The protocol requirement is now
`~> 0.9.1`; update any application constraint that still selects 0.8.x, then run
`mix deps.update bounded_authority_report_adapter bounded_authority_protocol`.

Protocol 0.9.0 added canonical-signature refusals to its producers. The adapter already
normalizes ES256 signatures and validates signing results, so its signing API and wire formats
are unchanged. The Livebook and its diagram now ship in the Hex archive and HexDocs.

## 0.11.0: options are checked; the protocol dependency is a range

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
  **A caller passing `nil` explicitly, for example `sign_report(report, handle, nil)`, now
  gets an error**: pass `%{}` or drop the argument; calling an entry point with two
  arguments still means `%{}`.

### Telemetry gains one result class

A `sign_grant/3` refused with `:invalid_role_attestation` used to be reported with the
`:signing_failed` result class, the custody alarm. It now reports
`:invalid_role_attestation`. If a handler or alert matches the result classes exactly, add
the new one; a `:signing_failed` alert stops firing for role-attestation refusals.

### The protocol dependency is a range

The protocol requirement moves from the exact `== 0.8.0` to `~> 0.8.0`: the floor is the
release that carries the strict Ed25519 rule, and the ceiling is the next protocol minor.
The range itself changes no wire bytes, signing behavior or error atoms. If your
application locks `bounded_authority_protocol` at a 0.8.x release, `mix deps.get`
resolves it alongside this package without an override.

## 0.10.0: strict Ed25519 key acceptance and the BAP 0.8.0 pin

0.10.0 moves the exact protocol pin to `0.8.0`, the release that adds
`BoundedAuthorityProtocol.Ed25519`, and uses it in two places.

Migration notes:

- **A handle presenting a weak Ed25519 key is now refused.** If `public_key/1`,
  `key_identity/1` or `signing_identity/1` returns a small-order point, a non-canonical
  encoding or a string that is not on the curve, every entry point returns
  `{:error, :invalid_key_handle}` before `sign/2` is called. A key generated by any
  conforming Ed25519 implementation is unaffected.
- **The self-check is strict.** A signature that verifies under the raw backend but not
  under BAP's strict rule is now `{:error, :signing_failed}`. An ordinary signature from a conforming signer is unaffected.
- **No new error atom, no API change.** `mix deps.update bounded_authority_report_adapter`
  is the whole migration; the example app's lock moves with it.

## 0.9.0: content assertions and the BAP 0.7.0 pin

0.9.0 adds `sign_content_assertion/3` for BAP's standalone
`bap-content-assertion/1` profile, and the exact protocol pin moves to `0.7.0`, the release
that carries that profile.

Migration notes:

- **Existing entry points behave as before.** The pin move is additive for this library's
  existing calls; `mix deps.update bounded_authority_report_adapter` is the whole migration.
- **Identifier admission is unchanged by this pin move.** BAP 0.7.0 changes no existing
  profile's bytes or verdicts.
- **New closed error `:invalid_content_assertion`** for malformed options or missing or
  wrongly typed input members of `sign_content_assertion/3`; telemetry adds the
  `:content_assertion` object and maps that error to `:invalid_input`.
- **Code that builds `%BoundedAuthorityProtocol.V1.Bounds{}` literally** must add the new
  `content_bytes` key (a BAP 0.7.0 change); override maps are unaffected.
- **Pin policy:** this package now follows published protocol releases directly;
  consumers adopt protocol and adapter releases on their own schedules.

## 0.8.1: the documentation-truth patch

Documentation-only: the 0.8.0 package shipped the getting-started guide still showing
the `~> 0.7.0` install pin; 0.8.1 republishes with the pin reading `~> 0.8.0`. No
code, API, or dependency change: nothing for a consumer to do beyond preferring
0.8.1's docs.

## 0.8.0: the role-attestation gate and the BAP 0.6.0 pin

0.8.0 adds the optional `:role_attestation` input to `sign_grant/3`: an
authority-signed `bap-role-attestation/1` compact plus the caller-trusted attestor key
gate grant signing on the attested role being `"issuer"` and the attested subject
matching the handle's atomic signing identity, before `sign/2` is ever called.
The exact protocol pin moves to `0.6.0` (the role-attestation release; additive, no
verdict changes on existing input).

Migration notes:

- **Nothing changes for callers that do not supply `:role_attestation`.** The
  declaration-only issuer-role gate and every existing verdict are unchanged; `mix deps.update`
  under the new pin is the whole migration for existing consumers.
- **The gate binds to the handle snapshot, never caller input**: decoy
  `subject_key_id` / `subject_public_key` keys in the option are ignored, a keyword-list
  opts form is honored (not silently dropped), and an explicit `nil` is malformed.
- **V3's `sign_grant/3` fails closed on the option** with `{:error, :invalid_role_attestation}`
 : the profile is Ed25519-bound at schema 1, so no P-256 subject can be attested under it;
  the option is the major-1 surface's.
- **`sbom` (dev/test) moves ~> 0.11**: no consumer impact.

## 0.7.0: the ES256 surface (`BoundedAuthorityReportAdapter.V3`) and one v1 tightening

0.7.0 adds the contract-major-3 signing surface: the same four
standard instantiations over the `BAP3-ES256-SHA256` suite (EC P-256 keys,
raw `r || s` signatures with adapter-owned low-S normalization), selected by
module name. The exact protocol pin moves to `0.5.1`.

Migration notes:

- **Nothing changes for existing major-1 consumers or handles.** The v1
  signing path is byte-identical for valid v1 inputs (pinned by a
  byte-identity suite captured before the change).
- **One deliberate v1 tightening:** `sign_report/3` and
  `sign_local_loopback_report/3` now reject a `grant_compact` that is not a
  v1 grant (a v2 or v3 grant, or a malformed compact) with
  `{:error, :invalid_report}` before signing, instead of emitting an
  envelope that `BoundedAuthorityProtocol.V1.check_envelope/2` later rejects.
  Callers that fed grants of another major see the earlier, clearer error.
- **v3 handles** return the 65-byte uncompressed-SEC1 public key and the
  64-byte raw `r || s` signature (DER is rejected as `:signing_failed`;
  convert at the handle). See the [P-256 custody guide](key-custody.md) and the
  doctor's `--major 3` gate.

## 0.6.3

The protocol pin moves to `bounded_authority_protocol == 0.4.1`: the September 17, 2026 protocol
release is wire-identical to 0.4.0 (docs and tooling only), so no signing or verification
behavior changes; consumers gain nothing functional and lose nothing by staying on 0.6.2 with
protocol 0.4.0 until they choose to move. Also in 0.6.3: the spitfire 0.4.2 transitive and the
README cross-links to the protocol repository.

## 0.6.2

Repository tooling release: no library code, API, or runtime-dependency change; nothing
for a consumer to do. This release ported the developer surface to Windows rather than
adding a CI leg for it: the dependency-currency gate is an `.exs` (same behavior), the
`mix ci` alias uses an env-guard instead of `env(1)` re-execs, the release gates spawn
`mix` through a Windows shim and avoid `mktemp`/`Path.wildcard`/cwd-directed tar
extraction (each a real Windows defect found while porting), and `.gitattributes` keeps
every checkout byte-identical. Developer portability across macOS, Linux, and Windows is
a property of the developer setup, proven on a developer machine, not a CI leg.
One named test exclusion: `DriftProbeTest` skips on Windows: its stub harness intercepts
git/curl via POSIX shebang exec, which Git Bash bypasses (the drift probe itself runs
there); the exclusion is declared in the workflow's gate-job comment.

## 0.6.1

Repository tooling/hygiene release: no library code, API, or runtime-dependency change.
The repository now enforces its own toolchain: builds refuse Erlang/OTP majors outside the
supported set {27–29} at config load, before compilation. OTP 25 and 26 are
explicitly outside the set: `bounded_authority_protocol` 0.4.0's codecs decode through
OTP 27's `:json` module, so the stack cannot compile its test battery there (probe-proven
on the official `elixir:1.18.4-otp-25` and `elixir:1.19.6-otp-26` images). The assert
lives in the repository's `config/config.exs`, which is NOT part of the published
package: consumers are unaffected. The CI matrix keeps its three lanes (1.18/27,
1.19/28, 1.20/29: one per supported major), now locked to the enforced set. A
dependency-currency gate (latest-first policy) runs in CI and `mix ci` for
both mix projects; dev-only dependency bumps: `dialyxir` 1.4.8, `ex_doc` 0.40.4
(example app: `req` 0.7.4). Nothing for a consumer to do.

## 0.6.0

The protocol dependency now selects `bounded_authority_protocol == 0.4.0` exactly
(from `== 0.3.0`; released September 14, 2026). BAP 0.4.0 is additive: the v2 contract-major
lands beside the byte-frozen v1 profile. The exact dependency change breaks resolution for
consumers retaining BAP 0.3.x, with zero adapter behavior change. (The protocol's
0.4.1, a wire-identical tooling and docs patch, arrived with adapter 0.6.3 above.) The four signing APIs, return shapes,
key-handle contract, telemetry, and produced V1 wire forms are unchanged.

Run `mix deps.get` and confirm your lock contains one BAP 0.4.0 entry. Do not
override this package back to BAP 0.3.x or retain parallel BAP lines.

## 0.5.0

The protocol dependency now selects `bounded_authority_protocol == 0.3.0`
exactly. BAP 0.3.0 adds the local-loopback application-proof profile without
changing any standard `dpop+jwt` byte, bound, or verdict: the four existing
signing APIs, return shapes, key-handle contract, telemetry, and produced V1
wire forms are unchanged, and the standard conformance oracle re-ran green at
the new pin. The version moves to a pre-1.0 minor because the exact pin is a
package-resolution break for consumers retaining BAP 0.2.x.

New capability: `sign_local_loopback_report/3` signs the byte-distinct
`ba+loopback-proof` profile for canonical `http://127.0.0.1` / `http://[::1]`
targets with a mandatory nonce. Existing entry points are unaffected; the new function
uses the same closed `sign_error()` set. Local-loopback HTTP is
plain HTTP (no TLS, not equivalent to HTTPS); the verifying host owns nonce
reservation, replay control, and listener-derived target state.

Run `mix deps.get` and confirm your lock contains one BAP 0.3.0 entry. Do not
override this package back to BAP 0.2.x or retain parallel BAP lines.

## 0.4.0

The protocol dependency now selects `bounded_authority_protocol == 0.2.0`
exactly. This is a
pre-1.0 minor release because consumers retaining BAP 0.1.x cannot solve the new
exact dependency line. The adapter's four signing APIs, return shapes, key-handle
contract, telemetry, and produced V1 wire forms are unchanged.

Run `mix deps.get` and confirm your lock contains one BAP 0.2.0 entry. Do not
override this package back to BAP 0.1.x or retain parallel BAP lines.

## 0.3.0

Pre-1.0 feature release carrying everything the
[stability contract](#stability-contract) enumerates: the value-free
telemetry surface, the gate battery (coverage floor, dialyzer, doc warnings,
dependency audits), the package boundary check, the three-cell CI matrix, the
full guide set, the Igniter installer, the doctor preflight, and the
supply-chain workflow. At the time, this was a pre-1.0 release under SemVer §4. The stability contract later
took effect with 1.0.0.

## 0.2.1

- Documentation-only release (links into the repository's `examples/` fixed for the
  published docs).

## 0.2.0

- The protocol dependency moved from a git dependency to the public Hex package
  (`~> 0.1.1` at the time). Lockfiles that referenced the git remote should
  `mix deps.get` fresh.

## Stability contract

These are the public contracts in 2.0. A breaking change to anything below
requires a major version:

- The six major-1 signing functions and their return shapes:
  `sign_report/3` → `{:ok, %{grant: binary, proof: binary}}`,
  `sign_local_loopback_report/3` → `{:ok, %{grant: binary, proof: binary}}`,
  `sign_anchor/3` → `{:ok, %{anchor: binary}}`,
  `sign_grant/3` → `{:ok, %{grant: binary}}`,
  `sign_key_transition/3` → `{:ok, %{key_transition: binary}}`,
  `sign_content_assertion/3` → `{:ok, %{content_assertion: binary}}`,
  `sign_action_approval/3` → `{:ok, %{record: binary, content_assertion: binary}}`,
  the six `BoundedAuthorityReportAdapter.V3` functions with the same return shapes as
  their major-1 namesakes, and their `@spec` input maps (`report()`,
  `local_loopback_report()`, `anchor_input()`, `grant_input()`, `transition_input()`,
  `content_assertion_input()` and the options maps).
- `BoundedAuthorityReportAdapter.public_key_thumbprint/1` and its return shape.
- `BoundedAuthorityReportAdapter.Custody.purpose/1` and the closed purpose set.
- The closed error sets: `sign_error/0`, `anchor_sign_error/0`, `grant_sign_error/0`,
  `transition_sign_error/0` and `content_assertion_sign_error/0`, and `V3`'s matching
  types, including the fixed `{:producer_error, :invalid}` tuple shape (the
  local-loopback entry point shares `sign_error/0`). Action approvals on both suites use
  `action_approval_sign_error/0`.
- The key-handle behavior uses the two required callbacks above in 2.0. The adapter
  calls them in the caller's process and the handle owns its timeout.
- The telemetry surface: the two event names
  (`[:bounded_authority_report_adapter, :sign, :start]` and `[..., :stop]`), their
  measurement keys (`count`, `duration`), the closed metadata (`object` on both,
  `result_class` on `:stop`, and no other key), and `Telemetry.objects/0` and
  `Telemetry.classes/0`. Adding a metadata key is breaking by definition: the closed shape
  is the contract. A minor release may add an object with a new signing entry point, or a
  class with a new error, and says so in the CHANGELOG. The emitters
  (`Telemetry.sign_span/2`, `Telemetry.emit_start/1`, `Telemetry.emit_stop/3`) are
  internal from 1.0 on: attach a handler to the events instead. Hiding them is surface
  minimization, not a security boundary; any code can call `:telemetry.execute/3` with
  these event names.
- The doctor's preflight helpers. Both forms of
  `Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.check/4` return a map with exactly two
  keys, `:fatals` and `:advisories`, each a list of strings. The three-argument form
  accepts either key suite. `Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.shape_report/3`
  returns a string for a valid key of the requested shape and `nil` otherwise. Match on
  the finding classification. Use the 2.0 migration above for the new live probe. The
  `mix bounded_authority_report_adapter.doctor` task's flags (`--handle`, `--ref`,
  `--live`, `--major`) and its exit status (non-zero when a fatal finding exists or an
  argument is invalid, zero otherwise) are frozen too.
- The dependency posture: the required runtime dependencies are the public protocol
  package and telemetry, with optional Igniter installer support. Adding a required
  runtime dependency outside that graph is breaking.

### Naming conventions

The names predate 1.0 and stay: renaming them would break every caller for no change in
behavior. Read them this way:

- **The package name.** `bounded_authority_report_adapter` signs every object the protocol
  defines, not only reports. The name records where it started: adapting an application
  report into a signed proof.
- **Contract-majors.** The top-level `BoundedAuthorityReportAdapter` module is the
  contract-major-1 surface (Ed25519 keys). `BoundedAuthorityReportAdapter.V3` is the
  contract-major-3 surface (ES256, P-256 keys). This library signs contract-majors 1 and
  3; there is no `V2` module.
- **`sign_report/3`.** Takes the holder's report of one request and returns the envelope:
  the grant it was given and the proof it signs. `sign_local_loopback_report/3` is the
  local-loopback profile's sibling.
- **Input field names.** Inputs the adapter assembles itself use descriptive names
  (`issued_at`, `not_before`, `expires_at` on a grant). The content-assertion input is the
  protocol's payload, so its fields keep the protocol's member names (`iat`, `nbf`, `exp`).

### Reserved break-rights (changes that may land in a MINOR)

The following may change without a major, each announced in the CHANGELOG:

- Security fixes, including ones that narrow behavior (a construct previously accepted
  that should never have been).
- Behavior-correcting fixes where the shipped behavior contradicts the documented
  contract.
- New compiler warnings or dialyzer findings becoming errors (raise your floor, not
  your lockstep).

### Frozen regardless

The wire formats this library produces are the protocol package's, frozen per its
contract-major discipline: a proof, grant, anchor, or transition compact signed by
version N verifies under the protocol's rules for that version's wire profile. This
library never invents or extends a wire format.

# Changelog

## [2.0.0]: 2026-12-01

### Breaking changes

- Require `bounded_authority_protocol` `~> 2.0`. The library and example app lock
  protocol 2.0.0 from Hex.
- Custody implements `key_snapshot/1` and `sign/3`. Every signing path uses one immutable
  key version and checks its allowed purpose against the exact wire bytes. See the
  [custodian migration](docs/guides/upgrading.md#upgrading-to-version-2).
- `bap-action-approval/1` is produced only by `sign_action_approval/3` on either suite.
- The doctor's live check signs only with `:diagnostic_probe` and checks refusal under
  a real signing purpose. Failed checks produce fatal findings.

### Also changed

- Refuse to sign report proofs when the holder key differs from the grant or the
  proof's issue time is outside the grant window. These checks run before custody signs.
- Refuse to sign report proofs when the grant does not name the operation
  (`:operation_mismatch`) or the arguments do not satisfy its selectors
  (`:selector_mismatch`), using the protocol's `Selector.match_all/3`. These checks also
  run before custody signs.
- Consume a loopback challenge only after the receiver verifies the credential and
  binds the holder to the expected identity. Concurrent valid submissions can use
  the challenge only once.

## [1.5.1]: 2026-11-28

- Return `:invalid_action_approval` for malformed action approval record fields and
  bounds options on both suites. Protocol value and limit violations still return
  `{:producer_error, :invalid}`.

## [1.5.0]: 2026-11-28

- Add ES256 content assertion signing and action approval signing for Ed25519 and
  ES256. The new entry points use `key_snapshot/1` to capture an immutable signing reference.
- Require a torsion-free public key for Ed25519 action approval signing, matching the
  protocol verifier.
- Verify content assertions against the captured public key with the selected protocol
  verifier before returning the compact assertion.
- Move the protocol requirement from `~> 1.0` to `~> 1.5`. The library and example app
  lock protocol 1.5.0 from Hex.

## [1.4.0]: 2026-11-27

- Hex publication uses a short-lived, package-scoped token issued through GitHub Actions
  workload identity. Publication checks the package provenance and reads back both the
  package and documentation archives against the exact bytes qualified in CI.
- Publication checks that the packaged changelog has a nonempty entry for the version
  being uploaded, with no unreleased entries above it.
- Qualification checks installed Elixir and Erlang/OTP versions against the declared
  toolchain. Release evidence in Actions is available for seven days. The GitHub release
  carries the archives, checksums and CycloneDX SBOM for later verification.
- The integration guides clarify handle preflight, replay reservation and archive
  verification. Doctor findings use clearer diagnostic text.

## [1.0.1]: 2026-11-18

1.0.1 is a patch release: the public API and signed bytes are unchanged, and it ships the
reorganized guides and Livebooks.

- Attest checked package archives during qualification. Publish those exact bytes from an
  isolated Hex upload process, resume held package and docs uploads without replacement,
  and deliver the archive, checksum and CycloneDX SBOM through GitHub releases.

- Reorganize integrator guides and seven executable journey notebooks; qualify both checkout
  and exact published-package runs, recursive samples, source links and rendered links.
- Correct issuer-role, key-custody, return-shape and first-arrival replay claims. Document the
  host authorization, live revocation and durable replay/execution handoff.
- Reject duplicate or empty credential headers and mismatched methods, paths and queries
  in the HTTP demonstration.

- Audit the example project with both dependency feeds; add `mix_audit` as development and test tooling.
- Qualify against protocol 1.1.0: the library and example locks resolve it from Hex. The
  requirement stays `~> 1.0`, and the certified corpus pins are unchanged.

### Documentation

- Correct the released 1.0 stability policy and dependency graph throughout the guides.
- Describe every public signing result and the thumbprint helper's distinct binary result.
- Document all public types on both suites, including field units and representation widths.
- Distinguish pure verification facts from the verifying service's authorization policy.
- Keep tracked public prose focused on the technical contract and use plain US English.
- Check type documentation, result contracts and public-text hygiene automatically.
- Execute custody callback examples using real local cryptography and opaque references;
  run the P-256 selector example with an explicit development-only key handle.

## [1.0.0]: 2026-11-10

The 1.0 stability contract takes effect (see the upgrading guide).

### Added

- `BoundedAuthorityReportAdapter.public_key_thumbprint/1` returns the raw RFC 7638
  thumbprint of a 32-byte Ed25519 key or a 65-byte P-256 point in one call, through the
  protocol package's JWK functions, and `{:error, :invalid}` for anything else. A key
  handle's `thumbprint/1` is now one line; the guides, the install task's template, the
  doctor and the example app use it.
- The upgrading guide's stability contract is the 1.0 contract. It takes effect with
  1.0.0 and now also covers `public_key_thumbprint/1`, the doctor's `check/3`, `check/4`
  and `shape_report/3` (report keys and fatal/advisory classification, not message text),
  and the naming conventions the 1.0 surface keeps.

- New recipes cover an ES256 custodian handle returning DER, grants with `equals`,
  `one_of` and major-3 range selectors, attested issuer roles, key rotation and a telemetry
  custody alarm. Custodian handles require application-provided clients; the other examples
  run locally with development keys and checked `#=>` values.
- Consumer integration §4's verifier binds a P-256 identity too: it selects the
  contract-major from its configuration and the RFC 7638 preimage from the key type. The
  test suite runs it on contract-major-3 envelopes.
- The Livebook narrows a grant with `one_of` and `equals` selectors and shows the verifier
  refusing arguments outside them.

### Changed

- The public protocol dependency moves from `~> 0.9.1` to `~> 1.0` (protocol 1.0.0, which
  carries erratum 6). Protocol minors are additive or soundness repairs, so any 1.x release
  satisfies it.
- **`:role_attestation` refuses unknown keys.** A key other than `:compact`, `:attestor`
  and `:now` inside `sign_grant/3`'s `:role_attestation` option (a misspelled `:now`, a
  caller-supplied subject) returns `{:error, :invalid_role_attestation}` before any
  key-handle callback. Before, it was ignored, so a misspelled `:now` evaluated the
  attestation at the current time. Every other option already refused unknown keys.
- `Telemetry.sign_span/2`, `Telemetry.emit_start/1` and `Telemetry.emit_stop/3` are no
  longer documented: they are internal from 1.0. Their only callers are the signing entry
  points. The event names, measurements, closed metadata, `Telemetry.objects/0` and
  `Telemetry.classes/0` are the contract. If you called an emitter, attach a handler to the
  events instead. Hiding them is surface minimization, not a security boundary: any code
  can call `:telemetry.execute/3`.
- The doctor's findings no longer cite internal decision records; their classification is
  unchanged.
- The guides state that key-handle callbacks run in the caller's process with no timeout
  from the adapter, so a handle must bound its own remote calls.
- The errors guide, `sign_grant/3` and `V3.sign_grant/3` document the protocol's erratum 6,
  which this library inherits with protocol 1.0: a grant whose selector value holds a
  float-tagged whole number (`{:float, 2.0}`, at any depth or in a range bound) is refused
  with `{:producer_error, :invalid}` before `sign/2`. Pass whole numbers as
  `{:integer, n}`. A new test signs and verifies `equals`, `one_of` and range selectors on
  both surfaces and pins the locked protocol's verdict on those values.
- Development tooling: sbom 0.12.1 (with purl 0.5.2) accepts hex_core 0.21, so the `hex_core`
  override is gone and hex_core 0.21.1 arrives dev/test-only through sbom. CI moves to
  actions/checkout 7.0.1, upload-pages-artifact 5.0.0 and deploy-pages 5.0.1. Nothing shipped
  changes.
- This release pinned Hex 2.7.0 for reproducibility. Hex writes its client version into
  the archive metadata, so a different client produces different archive bytes.

## [0.12.0]: 2026-10-31

### Changed

- The public protocol dependency moves from `~> 0.8.0` to `~> 0.9.1`,
  adopting the producer-canonicality refusals introduced in 0.9.0. Signing APIs and wire
  formats are unchanged; consumers constraining the protocol to 0.8.x must update that constraint.
- The signer Livebook installs from public Hex and ships in both the package and HexDocs, with
  a rendered role diagram and a direct documentation entry.
- The content-assertion tests supervise their real-key handle process, avoiding a teardown race.

## [0.11.0]: 2026-10-29

A minor release: options that were silently ignored now apply or are refused.

### Breaking changes

- **Keyword-list options now apply.** Before, nine of the ten entry points ignored options
  given as a keyword list, so `sign_report(report, handle, issued_at: t)` signed at the
  current time. A keyword list is now the same call as the equivalent map, including nested
  `:bounds` and `:role_attestation` values, and `sign_content_assertion/3` accepts one (it
  refused it). If you pass keyword options, check that you meant them: they now take effect.
- **An unknown option key is refused.** Each entry point accepts only its documented option
  keys. An unknown key (a misspelling such as `role_attestaton:`, or a string key), a struct,
  or a present value of the wrong kind (`proof_id: nil`, `issued_at: "now"`) returns the
  entry point's closed input error (`:invalid_report`, `:invalid_anchor`, `:invalid_grant`,
  `:invalid_transition` or `:invalid_content_assertion`) before any key-handle callback.
  Before, it was ignored, so a misspelled `:role_attestation` signed with the gate off.
- **`nil` and other non-map options are refused.** `nil`, an atom, a number, a tuple or a
  binary in the options position returns the input error instead of the defaults, so
  `sign_report(report, handle, nil)` now fails. Pass `%{}` or omit the argument (calling
  with two arguments still means `%{}`).

### Changed

- The protocol dependency is now a range with a security floor, `~> 0.8.0`, replacing the
  exact `== 0.8.0` (amendment to protocol dependency policy, October 6, 2026). Libraries declare
  ranges and only applications lock exact versions. The floor is BAP 0.8.0, which carries the
  strict Ed25519 rule this library calls, so BAP 0.7.x never resolves; the ceiling is the next
  protocol minor (exclusive). Both project locks stay at BAP 0.8.0 and no wire byte, API or
  error atom changes. An application can now resolve this package alongside any BAP 0.8.x
  release. The dependency wall asserts the range shape (floor, ceiling, locked version) and
  fails on a requirement that admits 0.7.x, on an exact pin, and on a range that crosses the
  ceiling.
- The Livebook (`docs/notebooks/holder-request.livemd`) now covers every signing entry
  point: `sign_report/3`, `sign_local_loopback_report/3`, `sign_grant/3` (with and without the
  role-attestation gate), `sign_anchor/3`, `sign_key_transition/3`, `sign_content_assertion/3`
  and the four ES256 entry points in `BoundedAuthorityReportAdapter.V3`, including low-S output
  from a key handle that returns high-S. Each signer verifies with the public protocol package
  and is shown failing closed with the real error values, including the adapter's own wrong-key
  guard (`:signing_failed`) and `V3.sign_grant/3` refusing the role-attestation option. Keys are
  generated when the notebook runs.
- The README, getting-started, recipes and consumer-integration guides, the install task's
  generated comment, the package smoke check and the `edge_agent` example compute the raw holder
  thumbprint with the protocol package's documented `V1.Jwk.encode_public/2` and
  `V1.Jwk.thumbprint/2` instead of the undocumented `V1.Jwk.public_key_thumbprint_raw/2`.
- `mix bounded_authority_report_adapter.doctor` derives the expected thumbprint for both suites
  through the documented `V1.Jwk` and `V3.EcJwk` `encode_public/2` + `thumbprint/2` functions
  (byte-equal to the previous derivation on 200 random keys per suite; no verdict changes). The
  test tree reaches a thumbprint only through `TestKeys.holder_thumbprint_raw/1` and
  `TestKeys.ec_thumbprint_raw/1`, which use the same functions; the ES256 differential test runs
  through BAP's documented `V3.check_envelope/2`, and the request-digest tag
  test calls `V1.request_digest/3`.

### Fixed

- A `sign_grant/3` refusal with `{:error, :invalid_role_attestation}` was reported in
  telemetry as the `:signing_failed` result class, the custody-misconfiguration alarm,
  because the classifier had no clause for that atom. It now has its own class,
  `:invalid_role_attestation`, documented in the telemetry guide; the result-class axis
  gains that one value. A new test reads every error atom from the `*_sign_error` types of
  both suite surfaces and requires each to be classified, with only `:signing_failed` as
  the custody alarm.
- `t:BoundedAuthorityReportAdapter.V3.grant_sign_error/0` now lists `:invalid_role_attestation`,
  which `V3.sign_grant/3` has always returned when the options carry `:role_attestation`.
  A new test requires each V3 error type to equal its major-1 namesake and calls
  `V3.sign_grant/3` to pin the atom against the declared type.
- `mix bounded_authority_report_adapter.doctor`'s advisory for a missing `key_identity/1`
  now names every entry point that needs it: `sign_anchor/3`, `sign_key_transition/3`,
  `sign_content_assertion/3`, `V3.sign_anchor/3` and `V3.sign_key_transition/3` (it named
  only the first two). The `signing_identity/1` advisory names `V3.sign_grant/3` too. Both
  are built from one list in the adapter, and a new test derives that list by calling every
  public `sign_*/3` with a handle that records its callbacks, so the list cannot drift.
- The README, `CONTRIBUTING.md` and `AGENTS.md` described `mix ci` as stopping at the
  first failing step. It runs its steps in order and exits non-zero if any step failed, but
  a failing test suite (and a failing `mix hex.audit`) records the failure and lets later
  steps run. The docs now say so, and a test keeps them from claiming otherwise.
- Options given as a keyword list were silently ignored by `sign_report/3`,
  `sign_local_loopback_report/3`, `sign_anchor/3`, `sign_grant/3` (except
  `:role_attestation`), `sign_key_transition/3` and the four `V3` entry points, so a caller
  passing `issued_at: t` got a credential issued at the current time, with no error; and
  `sign_content_assertion/3` refused them. Every entry point now normalizes its options at
  the boundary through one helper: a keyword list is the equivalent map. A list that is not
  a keyword list with unique atom keys returns the entry point's closed input error
  (`:invalid_report`, `:invalid_anchor`, `:invalid_grant`, `:invalid_transition` or
  `:invalid_content_assertion`) before any key is resolved; other non-map values are
  covered by the next entry. The specs accept `keyword()`. Tests: a keyword `:issued_at` sets the proof's `iat`; malformed lists return
  the input error on all ten entry points; and a seeded generative test checks that map and
  keyword forms of random option sets give byte-identical results on all ten entry points.
- Any other options value (`nil`, an atom, a number, a tuple, a binary) was silently
  replaced by the defaults on every entry point except `sign_content_assertion/3`. It is now
  the entry point's closed input error, returned before any key-handle callback runs, so a
  caller passing `nil` explicitly gets an error. Calling an entry point with two arguments
  still means `%{}`. Tests: `nil` and `:foo` are refused on all ten entry points (they
  signed with the defaults before); a seeded generative test sends random non-map,
  non-keyword values to all ten and requires the input error with no callback called; and
  every entry point still signs when the options argument is omitted. The four tests that
  pinned the old fallback now assert the error.
- Unknown option keys were silently ignored, which failed open: a misspelled
  `role_attestaton:` signed a grant with the role-attestation gate off, and
  `%{"role_attestation" => ...}`, `issue_at:` or `[{nil, 1}]` were dropped without an error.
  A struct was accepted as options by nine of the ten entry points, and `proof_id: nil` or
  `false` fell back to a fresh UUID. Each kind of entry point now declares the option keys
  it accepts and the kind of each value, and refuses an unknown key, a non-atom key, a
  struct and a present value of the wrong kind with its closed input error, before any
  key-handle callback. Tests: each listed case on the entry points it applies to, through a
  handle that records every callback; a generative test adding a random unknown atom key
  (with or without valid options, as a map or a keyword list) to all ten entry points.
- Nested options follow the same rule: a `:bounds` or `:role_attestation` value given as a
  keyword list is the equivalent map (it was refused, or reached the role-attestation gate
  as a list), and a malformed one is refused before any key-handle callback. The
  role-attestation shape check (a binary `:compact`, a `HistoricalPublicKey` `:attestor`, an
  optional integer `:now`) now runs at the boundary as well as in the gate, so `nil` or a
  missing attestor returns `:invalid_role_attestation` without calling
  `signing_identity/1`. Tests: keyword and map nested values give identical results; seven
  malformed attestation values and three malformed bounds lists are refused with no
  callback; the map-versus-keyword generative test now converts nested maps too.
- The public-surface privacy test's throwaway repository turns off git's automatic
  maintenance (`maintenance.auto` false, `gc.auto` 0). From git 2.54, `git commit` and
  `merge` start a detached repack that keeps writing into `.git` after the command returns;
  on hosted CI (git 2.55) it can race the test's `File.rm_rf!` cleanup and fail with
  `:eexist`. A new test requires every script or test that runs such a git command to set
  both values. Test only; no API, wire, or signing change.
- Dev-dependency advisory sweep: `hex_core` 0.20.0 → 0.20.1 in the library lock
  (EEF-CVE-2026-96596, MEDIUM: `erl_tar:extract/2` loops forever on a GNU sparse member with
  a trailing hole; dev/test-only through the `sbom` tool under the existing `~> 0.20.0`
  override, not shipped; the example app's lock carries no hex_core). `mix hex.audit` and
  `mix deps.audit` both clean.
- Latest-first currency bump: `igniter` 0.8.4 → 0.8.5, with its `sourceror` 1.13.0 and
  `spitfire` 0.4.3 transitives, in the library lock (the optional install-task edge; not
  shipped). The currency meter found the drift before the release gate did.
- The example app's lock moves `bandit` 1.12.5 → 1.14.1 (EEF-CVE-2026-108529, -110314,
  -110499, -111101, -111103, -113436, -114213 and -115269: HTTP/2 and WebSocket
  request-amplification and limit-bypass fixes, several HIGH), with `thousand_island`
  1.6.0 and `plug_crypto` 2.2.1 (EEF-CVE-2026-105963). Example-only, within the `~> 1.0`
  pin; not shipped with the library.

### Documentation

- The README quick start now runs as written: a development key handle, an issuer signing
  a grant, a holder signing a proof, and a verifier checking the envelope. The getting-started
  guide walks the same loop step by step; the consumer-integration guide's verifier is a
  complete module; the telemetry guide's handler and the content-assertion example run as
  written; the HSM and KMS recipes' handles run against a real local signer, and the Plug
  recipe runs in the example app's tests. Excerpts that cannot run on their own are labeled
  as fragments and compiled with their free variables as stub parameters.
- Every public signing function's documentation lists its parameters, options, return
  value and closed error set, with an example; `BoundedAuthorityReportAdapter.V3`'s
  documentation adds a development P-256 key handle showing the DER-to-raw conversion.
  The `Telemetry` functions have doctests.
- Corrected: a malformed `invocation_id` is refused at signing time as
  `{:producer_error, :invalid}` (the getting-started guide said the verifier would reject
  it); `docs/guides/errors.md` now lists the wrong-major `:invalid_report` case, the full set of
  error types, and the `V3` differences, including `V3.sign_grant/3` refusing the
  `:role_attestation` option; the stability contract, telemetry and usage-rules pages
  cover `sign_content_assertion/3` and the `V3` entry points; usage rule 11 describes the
  protocol range instead of an exact pin; `CONTRIBUTING.md` runs `MIX_ENV=test mix ci`.
- The package description names every object the library signs.
- `SECURITY.md` points reporters to GitHub private vulnerability reporting, now enabled
  on the repository (the Security tab, "Report a vulnerability").
- Example operation names, URIs and values span several domains, and the guides no longer
  use internal planning identifiers.

### Added

- `test/doc_samples_test.exs` runs every Elixir code block in the README and the guides, in
  order, and every example in the API documentation, and checks each `#=> value` line. A
  block that is marked as a fragment must compile, with its free variables bound as stub
  parameters; a fragment-only page may not carry an unmarked block. It also runs the
  consumer-integration verifier against a real envelope (accepted) and against a different
  identity, a different body and a missing header (rejected); runs the HSM and KMS
  recipes' handles against a real local Ed25519 signer and verifies what they sign
  (including a contained client timeout); and checks that the README and getting-started
  define the same development key handle.
- `examples/edge_agent/test/plug_recipe_test.exs` runs the Plug recipe as written in the
  example app (which has Plug), wired to the consumer-integration verifier and the README's
  key handle: a real envelope is accepted once, and a replay, another identity's key and a
  missing header get 401.
- `test/bounded_authority_report_adapter/livebook_walkthrough_test.exs` runs the Livebook's cells
  against the repository source and compares each returned value with the output pinned under
  the cell; the evaluated-cell count must equal the pinned-output count. It also fails when a
  `sign_*/3` exported by a `lib/` module is never called in the notebook's code, when a cell is
  not formatted, and when the notebook's statement of the source version, protocol requirement
  and release state disagrees with `mix.exs` and the CHANGELOG. It runs in `mix test`, so in
  `mix ci` and CI.
- `test/bounded_authority_report_adapter/protocol_private_api_test.exs` fails when any file under
  `lib/`, `scripts/`, `examples/` or `test/` calls a `bounded_authority_protocol` function the
  dependency does not document. The private set comes from the dependency's compiled docs chunks
  (`@doc false` functions and every function of a `@moduledoc false` module); calls are read from
  parsed code, including pipes and captures, with aliases resolved.
- The doctor tests pin its expected thumbprint to a hand-built RFC 7638 digest for both suites,
  and an Ed25519 handle with a wrong-preimage thumbprint must trip the match fatal.

## [0.10.0]: 2026-10-13

Strict Ed25519 key acceptance and signature self-check, over BAP 0.8.0. Security advisory:
[GHSA-q9hh-mwwh-6cg6](https://github.com/baselabs/bounded_authority_report_adapter/security/advisories/GHSA-q9hh-mwwh-6cg6).

### Security

- Every signing entry point now refuses an Ed25519 key handle whose public key BAP's strict
  rule (`BoundedAuthorityProtocol.Ed25519.acceptable_public_key?/1`) rejects: a small-order
  point, a non-canonical encoding, or a string that is not on the curve. The handle gets
  `{:error, :invalid_key_handle}` before `sign/2` is called. This covers `sign_report/3`,
  `sign_local_loopback_report/3`, `sign_anchor/3`, `sign_grant/3`, `sign_key_transition/3`
  and `sign_content_assertion/3`. The ES256 (`V3`) entry points are unchanged.
- The signing self-check (the wrong-key guard) is now
  `BoundedAuthorityProtocol.Ed25519.verify_strict/3`, so a returned signature always
  verifies under BAP's strict rule. A signature the strict rule refuses is
  `{:error, :signing_failed}`.
- `mix bounded_authority_report_adapter.doctor` reports a refused Ed25519 key as a fatal.

### Changed

- The exact protocol pin moves `== 0.7.0` → `== 0.8.0` (requirement, both wall attributes,
  both locks; locked checksum
  `b5598cc5ba25f6ff4a2b55dab619bc2419b1d90cce9be3b1d4330d55a6da0bdb`). BAP 0.8.0 adds the
  public `BoundedAuthorityProtocol.Ed25519` module this release calls. No new error atom: the
  existing `:invalid_key_handle` and `:signing_failed` carry the new refusals. The protocol's
  strict-Ed25519 corpus is additive; the `v1/vectors/grant-holder-proof.json` vector is unchanged.

## [0.9.1]: 2026-09-28

Documentation-truth release: the 0.9.0 package shipped the pre-rewrite README.
The library-user README rewrite landed on master minutes after the 0.9.0
publish, and a Hex release keeps the README frozen in its tarball from publish
time, so the registry page kept showing the release-log prose the rewrite had
removed. This release carries the rewritten README, so the registry page and
the repository match.

The protocol pin for this release was `== 0.7.0`.

## [0.9.0]: 2026-09-28

The content-assertion release: `sign_content_assertion/3` over BAP 0.7.0.

### Added

- `sign_content_assertion/3`: signs BAP's standalone `bap-content-assertion/1`
  profile from the caller's twelve payload members through BAP's typed producer and
  profile assembler, with the protected key identifier taken from the handle's atomic
  `key_identity/1` and the shared wrong-key guard. Options must be a plain map.
- The closed `:invalid_content_assertion` error and the value-free `:content_assertion`
  telemetry object (its input error maps to `:invalid_input`).
- The protocol pin follows published BAP releases directly. It supersedes
  the former alignment with the authority runtime's pin; no consumer's pin gates an
  adapter release. `scripts/check-bap-drift.sh` no longer reads any consumer repository.

### Changed

- The exact protocol pin moves `== 0.6.0` → `== 0.7.0` (requirement, both wall
  attributes, both locks; locked checksum
  `777c606660727781ba03b742e7a7785f2655814048fe365f415b3a0c7253e0a8`). The protocol adds
  the content-assertion producers, profile and conformance corpus without changing the
  existing `v1/vectors/grant-holder-proof.json` vector.
- CI runs on Linux only; macOS and Windows jobs are removed. Developer portability is
  unchanged. The CI-parity test pins the Linux lanes and rejects macOS and Windows
  runners.

## [0.8.2]: 2026-09-24

Documentation-truth patch: the 0.8.1 package SHIPPED README.md still showing the
`~> 0.6.0` install pin: three minors stale, the same defect class 0.8.1 was cut to
fix for getting-started, missed because the docs-currency tripwire gated only
getting-started (the tripwire now covers the README's install block too). A fresh
consumer following the shipped README resolved 0.6.x. Beyond the pin, this patch
ships the full docs-corpus standards-review sweep (README, charter, upgrading,
consumer-integration, telemetry, errors, ROADMAP, the examples READMEs): the
upgrading guide's 0.6.0 section misstated its own protocol pin (`== 0.4.1`; 0.6.0
shipped `== 0.4.0`), the loopback profile's provenance was misattributed to BAP
0.4.0 (it is 0.3.0's), the charter under-counted the landed instantiations (the
local-loopback signer was omitted), the telemetry/errors copy said "four entry
points" over five-row tables, and the upgrading stability-contract link targeted a
nonexistent anchor. Cross-reference census: every decision-record and roadmap citation, relative doc
link, and module/function reference in the public corpus resolves, and the README's
registry checksums were re-verified against the published tarballs. One
moduledoc article fix in lib/ (documentation-only). No code, API, or
dependency-requirement changes.

## [0.8.1]: 2026-09-23

Documentation-truth patch: the 0.8.0 package SHIPPED docs/guides/getting-started.md still
showing the `~> 0.7.0` install pin (the version-literal sweep for 0.8.0 missed it.
its grep died on a non-matching glob and reported nothing; the tag's supply-chain
evidence lane caught the drift at `docs_currency_test`'s getting-started pin check,
and the packaged copy was confirmed stale by unpacking the published tarball). A
fresh consumer following the shipped getting-started would have resolved 0.7.0.
No code changes: the pin reads `~> 0.8.0`, the gate battery is green on the patched
tree, and this patch re-runs the release-package evidence lane on a fresh tag.

## [0.8.0]: 2026-09-23

The role-attestation release: the first adapter release whose
`sign_grant/3` can gate on a role binding signed by the authority, over BAP 0.6.0. The
gate is optional and additive: absent `:role_attestation` the declared-role gate and
every existing verdict are unchanged. V3's
`sign_grant/3` fails closed on the option (the profile is Ed25519-bound at schema 1).

### Added: the role-attestation gate on `sign_grant/3` (BAP 0.6.0)

- `sign_grant/3` gains the optional `:role_attestation` option: when supplied with a
  `bap-role-attestation/1` compact signed by the authority and the caller-trusted attestor
  context (a
  `BoundedAuthorityProtocol.V1.HistoricalPublicKey` trust-root), the gate calls
  `BoundedAuthorityProtocol.RoleAttestation.V1.verify_attestation/2` with the expected
  subject binding taken from the handle's atomic `signing_identity/1` snapshot rather
  than caller input. It requires the attested role to be `"issuer"`. The gate fires before
  `sign/2` and before any producer call; any failure (malformed option, attestor signature,
  subject binding, self-attestation, window containment, now-window, non-issuer role) is the
  single closed `{:error, :invalid_role_attestation}`. Absent the option, the
  declared-role gate is unchanged. The adapter now runs two sign-time checks (the
  wrong-key guard and this gate); neither verifies the content it signs.
- The BAP pin moves `== 0.5.1` -> `== 0.6.0` (the role-attestation release) in the one-commit
  discipline: the mix.exs requirement, both wall attributes, and both locks. The full
  0.5.1..0.6.0 span, enumerated and classified (reviewer-verified against the two Hex
  packages): `lib/`: the new `role_attestation/` tree (the feature this release consumes),
  the labeled `compact_jws`/`signing_input` kind touches, and the v1/v2
  wrong-width-signature closed-error-shape fix (error shape only, verdicts unchanged);
  `priv/conformance/attestation-profiles/role-attestation/v1/`: the certified 40-case
  profile corpus (executed through the dependency by `RoleAttestationCorpusTest`);
  `spec/` + `docs/`: the profile specification and the REQ-RA1 requirement map.
  The adapter adopts this release ahead of the authority runtime, superseding the previous alignment policy.

## [0.7.0]: 2026-09-22

### Added: the ES256 signing surface

- `BoundedAuthorityReportAdapter.V3`: the contract-major-3 sibling of the
  major-1 surface: `sign_report/3`, `sign_grant/3`, `sign_anchor/3`, and
  `sign_key_transition/3` over BAP's `BAP3-ES256-SHA256` suite (BAP 0.5.1,
  the ES256 contract-major-3 specification: EC P-256 keys, RFC 7518 §3.4 raw `r || s` signatures,
  `ES256` headers, `BAP3-*` separators). Major selection is the module name.
- The key-type discriminator: each major's resolvers accept exactly their
  suite's key shape: 32-byte Ed25519 on the major-1 entry points, the
  65-byte on-curve uncompressed-SEC1 P-256 point on `V3` (validated through
  the protocol package's certified arithmetic), and reject the other
  direction with `:invalid_key_handle` before `sign/2` is reached.
- Producer-owned low-S normalization in the `V3` tail, with the order
  pinned (raw scalar range check before the conditional subtraction): a
  handle returning a high-S spelling still yields conforming compacts; DER
  returns and out-of-range scalars close as `:signing_failed`. The ECDSA
  wrong-key guard is decorrelated from BAP's verifier and proven against it
  by a differential-agreement test.
- `mix bounded_authority_report_adapter.doctor` learns both key types and
  both majors: `--major 1|3` applies that surface's strict key-type gate,
  the `--live` probe verifies with the key's own suite algorithm (a high-S
  return is an advisory naming the adapter's normalization), and a
  thumbprint over the wrong RFC 7638 preimage is a fatal. The install
  scaffold states both surfaces, both key shapes, and the raw-`r||s` sign
  contract.
- The conformance harness executes all three certified corpora (v1 283 /
  v2 268 / v3 292 = 843 cases) through the pinned package's certified
  loader and runner, with each corpus's index SHA-256 pinned independently
  instead of checking only one vector.

### Changed: dependencies and one deliberate major-1 tightening

- The protocol pin moves `== 0.4.1` → `== 0.5.1` (release-span
  evidence in the bump commit; the ES256 activation is deliberate
  contract-surface adoption). mint
  1.10.0 → 1.10.1 in both locks (EEF-CVE-2026-82672, MEDIUM).
- `sign_report/3` and `sign_local_loopback_report/3` now reject a
  `grant_compact` that is not a v1 grant (a v2, v3, or malformed compact)
  with `{:error, :invalid_report}` at the producer, instead of emitting an
  envelope that fails downstream at `check_envelope/2`. The v1 signing
  path is byte-identical for valid v1 inputs (pinned by a byte-identity
  suite captured before the change). See `docs/guides/upgrading.md`.


## [0.6.3]: 2026-09-17

### Dependencies

- The protocol pin moves to `== 0.4.1` (the 2026-09-17 protocol release: a
  wire-identical tooling/docs patch). Root and edge-agent
  locks follow; the dependency-direction wall and upgrading guide carry the new
  version. Lock moved to the resolvable latest: spitfire 0.4.2 (a transitive of sourceror; 0.4.2
  reached the registry after 0.6.2 and the latest-first gate flagged it on the next run).
  No requirement changes; no direct dependency moved.

### Documentation

- README: the protocol-package pointers now carry both the hex.pm package and its GitHub
  repository, and state the one-directional dependency: this adapter depends on the protocol
  package (never the reverse), and the protocol package's README describes this adapter as its
  holder-side companion.

## [0.6.2]: 2026-09-17

### Added: Windows CI lane and cross-platform developer surface

- The CI matrix gains a `windows-latest` lane on the pinned versions (Elixir 1.20.2 /
  OTP 29.0.3) in both jobs, proving clone → build → test holds on Windows (the parity test pins the OS dimension with its
  existing mutation proofs). The library itself gains no platform-specific code.
  nothing about the shipped package changes.
- The first Windows run red exactly where the cross-platform rule predicts, so the
  developer surface is ported, not just the lane: `.gitattributes` (`* text=auto
  eol=lf`: a CRLF Windows checkout failed `mix format --check-formatted`); the
  currency gate moves from a bash script to `scripts/check_deps_currency.exs` (same
  caller-cwd contract and rendered-table classification); the `mix ci` alias drops
  its POSIX `env(1)` re-execs for an env-guard first step (`scripts/ci_env_guard.exs`,
  preserving the refusal of a :dev boot) with the example job running through
  `scripts/ci_example.exs` (same steps, same order, abort-on-first-red); release-gate
  `mix` spawns route through a `cmd /c` shim on Windows; `mktemp` is replaced by
  `System.tmp_dir!/0`. Porting surfaced three Windows-only defects now fixed in the
  gates themselves: `:erl_tar` cwd-directed extraction silently extracted nothing
  (now `:memory` + `File.write!`), `Path.wildcard`'s `:filelib` underpinnings split
  only on `/` so a backslashed temp base matched nothing (the census is now a
  recursive `File.ls!` walk), and `File.rm_rf!` hit a delete race on still-open
  handles (cleanup now retries and warns: an ephemeral temp dir never reds a
  verdict). `DriftProbeTest` skips on Windows via a compile-time `@moduletag`.
  its stub harness intercepts git/curl through POSIX shebang exec, which Git Bash
  bypasses (the probe itself runs on Windows); the exclusion is named in the
  workflow's gate-job comment, never silent.

### Changed: documentation currency

- Docs sweep for this release: `getting-started`'s install floor moves `~> 0.5` →
  `~> 0.6.0` (matching the README, which it had drifted behind); `strategy.md` drops
  a stale hardcoded public-version number; the README's `mix ci` paragraph now names
  the currency gate, the gate battery, and the OS matrix (macOS/Linux/Windows); the
  Livebook was swept for version claims (none present) and its setup comment already
  corrected in 0.6.1 (BAP resolves from public hex.pm).

## [0.6.1]: 2026-09-16

### Changed: repository toolchain hygiene (no library-code or runtime-dep change)

- The repository now enforces its own toolchain: `config/config.exs` in both
  mix projects refuses to build on an Erlang/OTP major outside the supported set {27–29}
  at config load: before compilation and before dependency resolution. The set is
  probe-discovered, not hand-picked: OTP 25/26 have official images but are excluded
  because `bounded_authority_protocol` 0.4.0's codecs decode through `:json`, which
  enters stdlib in OTP 27 (probe-proven: the test battery fails compile on both, and
  `code:ensure_loaded(json)` is `{error,nofile}` there). The assert is NOT part of the
  published package (the `files:` allowlist excludes `config/`; the package census gate
  proves it): consumers are unaffected. The CI matrix's three lanes (1.18/27, 1.19/28,
  1.20/29) are now lockstep-bound to the enforced set: mix range, config set,
  `.tool-versions`, and lanes move in ONE commit.
- Dependency-currency gate: `scripts/check-deps-currency.sh`: caller-cwd,
  classifies the RENDERED `mix hex.outdated` tables (direct + `--all`; whitespace-anchored
  status matches), fails on resolvable drift and on an unrendered (unverified) state,
  reports resolver-rejected pins with their requirement chains. Runs in both CI jobs
  after dependency install and in both project sections of `mix ci`.
- Latest-first dependency sweep (dev/test-only; the shipped requirement set is
  unchanged): `dialyxir` 1.4.7 → 1.4.8, `ex_doc` 0.40.3 → 0.40.4, and transitive
  `sourceror` 1.12.2 → 1.12.3 (released to hex.pm mid-audit; the new currency gate
  caught it on its first battery run and blocked the release until resolved); example
  app `req` 0.7.2 → 0.7.4 (the example's lock had drifted behind the library's).
  `mix hex.audit` / `mix deps.audit` clean on both projects.
- Docs re-trued to the enforced-set story (README, getting-started, upgrading: which
  also gains the missing 0.6.0 section and drops a stale Unreleased block that
  duplicated shipped 0.3.0 content); the Livebook setup comment's claim that BAP is
  fetched from a "private git remote" is corrected (it resolves from public hex.pm);
  the notebook's cells were executed end-to-end (8 cells, all pinned verdicts).

## [0.6.0]: 2026-09-14

### Changed

- Track the protocol's 0.4.0 release: the `bounded_authority_protocol` pin moves `== 0.3.0` →
  `== 0.4.0` together with the dependency-wall attributes and the lock (one deliberate commit,
  as the wall's gate demands). 0.4.0 is additive: the v2 contract-major lands beside the
  byte-frozen v1 profile; the adapter consumes v1 producers and the local-loopback profile,
  both unchanged. This release updates the dependency without changing adapter behavior:
  the full battery (coverage, dialyzer, package census, two-build reproducibility, the
  edge-agent example) runs green against the resolved 0.4.0.
- Dev-dependency advisory sweep: `mint` 1.9.3 → 1.10.0 (EEF-CVE-2026-82728 HIGH,
  EEF-CVE-2026-82729 MEDIUM: dev-only req/finch path, not shipped) and `igniter` 0.8.3 →
  0.8.4 (EEF-CVE-2026-82584 LOW). `mix hex.audit` and `mix deps.audit` both clean.

## [0.5.0]: 2026-08-31

### Added: explicit local-loopback application-proof signer

- Add `sign_local_loopback_report/3`: the holder-side signer for BAP's
  byte-distinct `bap-application-proof/local-loopback-http/1` profile
  (`typ: "ba+loopback-proof"`, the local-loopback profile introduced in BAP 0.3.0). Same report shape,
  key-handle callbacks, `%{grant, proof}` envelope, and closed error set as
  `sign_report/3`; two profile divergences: the nonce is required (non-empty
  binary), and only canonical literal-loopback HTTP targets
  (`http://127.0.0.1[:port]/path`, `http://[::1][:port]/path`) sign. Admission
  is delegated to BAP's local-profile producer: this library adds no URI logic
  and never rewrites a caller-supplied target; `localhost`, other `127/8`
  spellings, integer/hex/octal IPv4, mapped/expanded IPv6, userinfo, trailing
  dots, percent-encoded hosts, uppercase schemes, explicit `:80`,
  leading-zero ports, dot-segment paths, queries, fragments, HTTPS, and every
  other non-canonical form fails closed as `{:producer_error, :invalid}`.
- Profile selection is the function name. No profile option exists on
  `sign_report/3`, and none is inferred from the URI, headers, environment, or
  a failed producer call. Standard `dpop+jwt` bytes and loopback bytes are
  mutually rejected in both directions (structurally: kind-gated assemblers,
  typ-gated parsers).
- Telemetry: the object axis gains `:local_loopback_report` (additive; the
  closed, value-free event contract is unchanged).

### Changed

- Select `bounded_authority_protocol == 0.3.0` exactly (from `== 0.2.0`).
  Root/example locks and the dependency wall move together in one commit. The
  span is `lib/`-non-empty (the profile surface), so the bump rides an
  explicit supersession of the former alignment default.
  with re-alignment expected at the authority runtime's next dependency pass.
- `sign_report/3` and all standard `dpop+jwt` behavior are unchanged; the
  shared signing tail is parameterized by the BAP assembler (standard vs
  profile) with no behavior change to the four existing entry points.

### Verification

- Execute BAP's complete local-loopback profile corpus through the dependency
  (8 proof cases x decode-local/decode-standard/envelope verdicts, 36 URI
  admission cases, index sha256 self-verification, byte-exact certified-proof
  reproduction) alongside the unchanged standard corpus oracle; prove the
  exact `sign/2` message equals BAP's local-profile signing input and that
  assembly is BAP's.
- Mutation-prove the guards: profile selection, the mandatory nonce, the
  literal-host pass-through (the silent-rewrite design reds the deceptive-host
  matrix), BAP-delegation (bounds-dropping and cross-pair wiring each red),
  corpus verdict comparison, and producer-input drift.
- Run the external-consumer smoke over real IPv4 and IPv6 loopback listeners
  (the example app signs, POSTs, and verifies via the profile's
  `check_envelope`; standard bytes are rejected there and loopback bytes by
  the standard receiver; wrong-nonce and replay rejections are exercised).
- Full library/example gate battery, package census + unpacked-package
  consumer smoke, two-build reproducibility, and the supply-chain workflow on
  the tag.

## [0.4.0]: 2026-08-27

### Changed

- Select `bounded_authority_protocol == 0.2.0` exactly, matching the authority
  suite's recertified protocol identity. Root/example locks and the dependency
  wall move together to one BAP 0.2.0 line; no vendoring, dual protocol line,
  or consumer override is used.
- Preserve the public signing surface (`sign_report/3`, `sign_anchor/3`,
  `sign_grant/3`, `sign_key_transition/3`) and caller-owned/non-exporting
  key-handle boundary. The BAP release span changes conformance-corpus tooling,
  not the consumed V1 signing/runtime surface, and records no wire, bound,
  verdict, or SDK behavior change.
- Advance the pre-1.0 minor version because the new exact BAP constraint is a
  package-resolution compatibility break for consumers retaining BAP 0.1.x;
  runtime and V1 wire compatibility remain unchanged.
- Teach the ecosystem drift probe to read BA's exact Hex requirement and lock
  as well as its legacy git-ref form, so exact BAP 0.2.0 alignment is reported
  instead of withheld after BA's own Hex migration.

### Verification

- Prove the published 0.3.0 package cannot resolve with exact BAP 0.2.0, then
  prove this release resolves one BAP 0.2.0 line.
- Re-run the BAP grant-holder-proof conformance oracle and all four adapter
  producer round-trips, including meaningful signature tamper, wrong holder,
  widened request, malformed signature, and key-provider failure rejection.
- Rebuild the shipped archive twice, compile an unpacked-package consumer, and
  run the full library/example, static-analysis, dependency-audit, package,
  reproducibility, installation/doctor, and supply-chain batteries.

## [0.3.0]: 2026-08-26

This historical pre-1.0 feature release preceded the stable contract. At the time it required
real consumer use and the surface settles;
the stability contract in [upgrading.md](docs/guides/upgrading.md) stands as the
PROPOSED freeze that 1.0 will publish, not an operative one. Everything the
contract enumerates is in this release and pinned by the doc-currency tripwire:
the four signing functions, the closed error sets, the key-handle behavior, the
value-free telemetry surface, the dependency posture: plus the gate battery,
the package-boundary and reproducibility gates, the CI matrix, the guide set,
the Igniter installer, the doctor preflight, and the supply-chain workflow.

### Documentation

- Reconcile the governing charter, strategy, contributor guide, and examples to the live release
  state: 0.2.1 and its source are public, it consumes BAP from Hex, and the separate authority
  runtime is not a dependency.
- Remove private-consumer identifiers and deployment-specific topology from the tracked public
  surface and rewritten repository history; harden the hash-based gate over tracked files, commit
  messages, historical paths, every reachable commit snapshot, merge content, and annotated-tag
  messages.

### Added

- Supply-chain parity: a tag-push supply-chain workflow (exact archive built through
  the full gate battery, SHA256SUMS, SLSA provenance + CycloneDX SBOM attestations via
  actions/attest, in the SLSA build/attest split: the build job holds NO signing
  permissions (it runs third-party code); the attest job is minimal-permission and
  runs no project code; artifact names derived from
  mix.exs @version, never hardcoded) and the release-candidate reproducibility gate
  (`scripts/check_reproducible.exs`, the protocol sibling's pattern read first-hand: two
  fresh source-tree copies, independent deps.get + hex.build, byte-identical SHA-256
  required) wired as a mix ci + CI battery step. RED-proven: a packaged source tampered
  between the two builds reds the gate (digests diverge, exit 1). SECURITY.md gains the
  consumer verification procedure (SHA256SUMS, gh attestation verify, hex.pm
  cross-check).
- `mix bounded_authority_report_adapter.doctor --handle MyApp.HolderKey [--ref term]
  [--live]`: the handle-contract preflight (read/probe only, no side effects):
  FATAL on an unloaded module, a missing required callback (`sign/2`,
  `public_key/1`, `thumbprint/1`), or a `public_key/1` that does not return a
  32-byte key for the ref; ADVISORY on the operation-blocking optional callbacks
  (`key_identity/1` absent blocks anchors/transitions, `signing_identity/1`
  absent blocks grants) and, with `--live`, a wrong-key probe that signs a
  DOCTOR-GENERATED synthetic message and runs the adapter's own verify guard
  before the first real signing call. Every fatal check is RED-proven by a
  scratch module missing exactly that thing. Plus an invocation-id guidance
  section in getting-started (the UUID grammar gate and the
  fails-far-from-the-cause trap).
- Igniter installer: `mix bounded_authority_report_adapter.install --module MyApp.HolderKey`
  scaffolds a starter key-handle (all five callbacks present so the behavior compiles
  clean; every body raises until you wire your custody store: nothing key-shaped is
  ever uncommented FOR you), imports the dep into the consumer's `.formatter.exs`, and
  carries the which-callback-matters-for-which-operation contract as comments.
  `:igniter` (~> 0.8) is an OPTIONAL dependency (unscoped, so consumer builds order it
  before this package and the real task compiles; without it the file compiles to a
  fallback task that raises with the one-line remedy). Smoke-verified end-to-end in a
  scratch consumer: install → wire a dev key → sign_report → check_envelope green.
- Governance surface: [CONTRIBUTING.md](CONTRIBUTING.md) (the per-file floor, the
  surgical-pathspec discipline, red-first + mutation-proof expectations, the bump
  policy pointer), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (Contributor Covenant v2.1,
  the canonical text with the reporting contact substituted),
  [docs/guides/upgrading.md](docs/guides/upgrading.md) (per-version notes newest-first + the **1.0
  stability contract**: the public surface enumerated: the four signing functions and
  their return shapes, the four closed error sets, the key-handle behavior, the
  telemetry surface, the dependency posture: with reserved break-rights and the
  frozen-wire-formats statement), and an enriched
  [SECURITY.md](SECURITY.md) (security invariants restated from the charter for
  reporting, a report-content checklist, acknowledgment ≤7 days + weekly status as a
  best-effort cadence, not an SLA). All four shipped in the package and extras.

- [Recipes](docs/guides/recipes.md) and a [security model](docs/guides/security.md), shipped in the
  package and indexed: compile-paste-verified integration shapes for a network-HSM handle
  (with the timeout-to-safe_callback exit-catch posture), a KMS handle (why
  `key_identity/1` must be ONE atomic version snapshot), and a condensed Plug consumer;
  plus the porting note for non-Elixir holders (the spec's signing-input and compact
  sections by durable identity, the conformance corpus as the oracle: closes the
  "signing beyond Elixir" residual as documentation, not a second-language SDK). The
  security doc's named misuses each state the consequence: caller-supplied key ids,
  skipped identity binding, missing replay reservation, trusting the declared issuer role as
  role separation, value-carrying telemetry, and shipping the test-support handle.
- Doc-currency tripwires (`test/docs_currency_test.exs`) + the regression-pinned
  Livebook: the round-trip notebook now commits its expected cell outputs
  (`persist_outputs`; verdicts and counts pinned: volatile bytes like thumbprints
  and sizes deliberately excluded and annotated). The tripwire suite diffs
  docs/guides/errors.md's atoms against the lib's error `@type`s both directions (generic
  scans: a future atom the docs don't cover reds), resolves every backticked
  `fun/arity` in usage-rules.md against the adapter's exports and behavior callbacks
  (arity-exact), checks the README Documentation index against the ex_doc extras both
  directions, and pins the getting-started dep requirement to the current version.
  Mutation-proven: a deleted atom row, a renamed function, a novel lib atom, a
  callback-arity drift, and an index-only link each red the suite. On landing, the
  identifier pass surfaced a doc inconsistency (usage-rules said
  `V1.Json.decode/1`; the shipped call shape is /2): fixed in both guides.
- Core DX guides, shipped in the package and indexed from the README:
  [usage-rules.md](usage-rules.md) (12 flat rules, exact identifiers, reasons folded
  in: the rule that the issuer-role gate only rejects declarations leads),
  [docs/guides/errors.md](docs/guides/errors.md)
  (all four closed-atom error sets as atom → meaning → what to check → recovery, authored
  to be mechanically checkable against the `@type`s), and
  [docs/guides/getting-started.md](docs/guides/getting-started.md) (first sign in minutes with a
  self-contained dev handle, then the path to a production handle).
- Value-free sign telemetry: the four signing entry points now emit a closed two-event
  surface (`[:bounded_authority_report_adapter, :sign, :start|:stop]`) with monotonic
  duration and atoms-only metadata (`object` in `[:report, :anchor, :grant,
  :key_transition]`; `result_class` in `[:ok, :invalid_input, :invalid_key_handle,
  :signing_failed, :producer_error]`: never key ids, message bytes, report content, or
  error values). The emitters are shape-validated (off-shape emissions are refused with
  `{:error, :telemetry_invalid}` instead of emitted: the mechanical value-free
  guarantee, tripwire-proven by planting a key id into the metadata and watching the
  stop event vanish), telemetry never alters a signer's return, and a raise inside the
  signer still propagates. `docs/guides/telemetry.md` documents the event/class tables, the
  alerting guidance, and the attach example; a docs-parity test diffs the tables
  against the emitter's closed sets. Adds `:telemetry` (~> 1.3, zero transitive deps)
  as the first runtime dependency besides the protocol package itself.
- Library gate battery, parity-pinned between `mix ci` and the CI workflow's gate job:
  a coverage floor (`mix test --cover`, threshold pinned one display-hundredth under the
  measured 76.79%: Mix compares the raw ratio, so 76.78 is the tightest flake-free pin), dialyzer
  (PLT + analysis under `:test` so `test/support/` is analyzed), doc warnings
  (`mix docs --warnings-as-errors`), and the library's own dependency audits
  (`mix hex.audit` + `mix deps.audit` via mix_audit, both dev/test-only). Each gate is
  mutation-proven red-capable, and the CI advisory parity test now pins the full battery
  step order in both orchestration surfaces: dropping any one battery step reds parity.
- CI compatibility matrix: both workflow jobs now run a three-cell Elixir/OTP matrix
  (1.18.4/27.3.4.14, 1.19.5/28.5.0.3, 1.20.2/29.0.3: the protocol sibling's proven
  lanes, `fail-fast: false`), with every cell running the identical battery. `mix ci`
  stays pinned to the local asdf lane and is documented as such in the workflow. The
  parity test pins the exact cells per job and that setup-beam consumes the matrix
  variables: a dropped lane reds (a lane that never runs looks green by absence).
  Validated with actionlint only (Actions billing-blocked; the limitation is stated in
  the commit). The dead git-pin-era "configure git for private deps" steps were already
  removed with the gate battery.
- `scripts/check_package.exs`: the shipped-artifact gate (pattern: the protocol sibling's
  package check, adapted): builds the exact Hex archive, unpacks it, asserts the payload
  census against the expected file set exactly in BOTH directions (a stale `files:`
  allowlist and an accidental inclusion both red), pins the outer metadata (version and
  requirement read from the live project config, so the pin never drifts on a bump),
  compiles the unpacked package in :prod, and compiles + smoke-runs a minimal consumer
  against the UNPACKED artifact: a self-implemented key handle, a
  sign_report → check_envelope positive, and a tampered-request negative. Mutation-proven:
  dropping a shipped file from the allowlist reds the census; a corrupted consumer reds
  its compile. Runs as a `mix ci` + workflow gate step; scratch-cleaned per run.
- Guard against silent protocol-version drift: the dependency-direction wall now pins the
  resolved `mix.lock` version (mutation-proven, including the `0.1.20` prefix-extension
  case), an exact identity invariant ties the wall's requirement floor to its locked-version
  attribute, and the edge-agent example asserts its lock resolves the protocol at the
  same version as the library's (a split between them would put the two CI jobs on
  different protocol spans).
- `scripts/check-bap-drift.sh`: a read-only, one-command ecosystem drift check (locked
  version vs hex.pm releases vs the authority runtime's pin vs protocol main, with the
  release span's `lib/` delta classified). A probe for audit and bump sessions, not a
  gate.

### Changed

- Fixed every Ed25519 signing call site to `:crypto.sign/4`'s documented contract.
  `:eddsa` with digest `:none` and the curve in the key list. The previous form passed
  the curve (`:ed25519`) in the digest slot, which the runtime tolerates but OTP 29's
  typespec rejects: the new dialyzer gate surfaced it as 35 findings across the
  test-support fixtures and the edge example (zero in `lib/`). Signatures are
  byte-identical under both forms (probed first: both verify), and the full suite is
  green after the sweep. The one intentional contract-violating fixture keeps its
  violation under a narrowly-scoped `@dialyzer` annotation.
- Removed the vestigial "configure git for private deps" CI steps and comments from both
  workflow jobs: the protocol package has been consumed from public Hex since 0.2.0 and
  neither project lock carries a git dependency.
- Re-align the protocol dependency to `bounded_authority_protocol` 0.1.2 (`~> 0.1.2`),
  the authority runtime's pin.
  The release span's `lib/` delta is conformance tooling only
  (`conformance/{cli,report}.ex`: zero `V1.*` change to the consumed surface),
  `priv/conformance` is unchanged, and the protocol package's own `mix.exs` carries a
  version-line-only change. The wall's requirement + locked-version attributes, both
  project locks, and the drift-guard mutation fixtures (plain drift `0.1.3`, prefix
  extension `0.1.20`) moved in the same commit.
- Dependency tracking gained a Hex-era mapping: the substrate moved to Hex
  consumption on 2026-08-20; the decision records how each policy term (the runtime's pin,
  the `lib/`-empty gate, the same-commit bump discipline, the conformance round-trip at the
  new version) maps onto release
  tags and the now-mechanical wall clauses. The one-vector conformance scope was reaffirmed.
- Independent full-range review hardened the drift probe to withhold release verdicts on a
  malformed Hex response and to select only BA's `:bounded_authority_protocol` ref; both paths
  now have executable regressions. The review also replaced the compatible-version and
  duplicated-predicate guard checks with exact shared predicates, each tamper-proven RED.

### Security

- The edge example now fails both `mix ci` and its GitHub job on Hex advisories in its own lock.
  Bandit moved from vulnerable 1.12.4 to 1.12.5, which fixes HIGH
  `GHSA-xj8g-532w-jv94` and MEDIUM `GHSA-x3gh-xhj4-3vq8`. The two orchestration
  commands are independently mutation-proven by the parity test.

## [0.2.1]: 2026-08-20

### Fixed

- Reference the repository's `examples/` (Livebook demo and edge-agent app) in prose rather than by
  relative link, since `examples/` is not shipped in the package: removes the dangling
  documentation links from the published README and consumer-integration guide.

## [0.2.0]: 2026-08-20

First public release on Hex.

### Added

- Holder-side companion signer for the Bounded Authority Protocol, with four instantiations of one
  shared signing tail: `sign_report/3` (holder proof), `sign_anchor/3` (boundary anchor),
  `sign_key_transition/3` (key transition), and `sign_grant/3` (grant, structurally gated to an
  issuer-role handle so a holder cannot mint a capability).
- Key-handle custody contract: the private key never enters the library; callers pass a
  `{module, ref}` handle implementing the signing callbacks against their own key store, and every
  sign path verifies its output against the public key before returning.
- Conformance round-trip against the protocol package's published oracle vectors, and a
  dependency-direction wall proving the adapter depends only on `bounded_authority_protocol`.
- A runnable edge-agent example and a self-contained Livebook demo (issuer → holder → verifier).

### Changed

- Consume `bounded_authority_protocol` from its Hex release (`~> 0.1.1`) rather than a source
  dependency.

## [0.1.0]

Internal genesis of the companion signer and its four signing instantiations, developed against a
source dependency on the protocol package prior to the protocol's first Hex release.

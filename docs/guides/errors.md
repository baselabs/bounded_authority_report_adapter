# Errors

Every signing entry point returns `{:ok, map}` or `{:error, reason}`, where `reason`
is a closed signing error atom or the fixed tuple `{:producer_error, :invalid}`.
Errors carry no key ids, message bytes or input content.

## Public function result contracts

Unqualified types belong to the function’s module. Signing functions also export a
`/2` form, equivalent to `/3` with `%{}` options, with the same result contract.

| Function | Success | Error |
|---|---|---|
| `BoundedAuthorityReportAdapter.sign_report/3` | `{:ok, envelope()}` | `{:error, sign_error()}` |
| `BoundedAuthorityReportAdapter.sign_local_loopback_report/3` | `{:ok, envelope()}` | `{:error, sign_error()}` |
| `BoundedAuthorityReportAdapter.sign_anchor/3` | `{:ok, anchor_compact()}` | `{:error, anchor_sign_error()}` |
| `BoundedAuthorityReportAdapter.sign_grant/3` | `{:ok, grant_compact()}` | `{:error, grant_sign_error()}` |
| `BoundedAuthorityReportAdapter.sign_key_transition/3` | `{:ok, transition_compact()}` | `{:error, transition_sign_error()}` |
| `BoundedAuthorityReportAdapter.sign_content_assertion/3` | `{:ok, content_assertion_compact()}` | `{:error, content_assertion_sign_error()}` |
| `BoundedAuthorityReportAdapter.sign_action_approval/3` | `{:ok, action_approval_compact()}` | `{:error, action_approval_sign_error()}` |
| `BoundedAuthorityReportAdapter.public_key_thumbprint/1` | `{:ok, <<_::256>>}` | `{:error, :invalid}` |
| `BoundedAuthorityReportAdapter.V3.sign_report/3` | `{:ok, envelope()}` | `{:error, sign_error()}` |
| `BoundedAuthorityReportAdapter.V3.sign_anchor/3` | `{:ok, anchor_compact()}` | `{:error, anchor_sign_error()}` |
| `BoundedAuthorityReportAdapter.V3.sign_grant/3` | `{:ok, grant_compact()}` | `{:error, grant_sign_error()}` |
| `BoundedAuthorityReportAdapter.V3.sign_key_transition/3` | `{:ok, transition_compact()}` | `{:error, transition_sign_error()}` |
| `BoundedAuthorityReportAdapter.V3.sign_content_assertion/3` | `{:ok, BoundedAuthorityReportAdapter.content_assertion_compact()}` | `{:error, BoundedAuthorityReportAdapter.content_assertion_sign_error()}` |
| `BoundedAuthorityReportAdapter.V3.sign_action_approval/3` | `{:ok, BoundedAuthorityReportAdapter.action_approval_compact()}` | `{:error, BoundedAuthorityReportAdapter.action_approval_sign_error()}` |

Success maps contain compact JWS strings: `envelope()` has `:grant` and `:proof`;
`anchor_compact()` has `:anchor`; `grant_compact()` has `:grant`;
`transition_compact()` has `:key_transition`; and `content_assertion_compact()` has
`:content_assertion`. `action_approval_compact()` pairs `:record` bytes with a
`:content_assertion`. A holder-proof call preserves the input grant unchanged.

Each signing function has an input-shape error: `:invalid_report` for both proof
functions, `:invalid_anchor`, `:invalid_grant`, `:invalid_transition`,
`:invalid_content_assertion` or `:invalid_action_approval` for the corresponding object.

Every signing error set also contains `:invalid_key_handle`, `:signing_failed` and
`{:producer_error, :invalid}`. `grant_sign_error/0` adds `:invalid_role_attestation`.

The `BoundedAuthorityReportAdapter.V3` entry points return the same atoms with the same
meanings, for P-256 keys; the differences are listed under [The V3 surface](#the-v3-surface).

## The shared errors

| Atom | Meaning | What to check | Fix |
|---|---|---|---|
| `:invalid_key_handle` | The handle is not a `{module, term}` pair; a handle callback the entry point needs (`public_key/1`, `key_identity/1`, `signing_identity/1` or `key_snapshot/1`) is missing, failed, raised, threw or exited; or it returned an invalid value: an Ed25519 public key that is not 32 bytes or that the protocol's strict rule refuses (small-order, non-canonical, not on the curve), an Ed25519 key that is not torsion free for action approval signing (`BoundedAuthorityProtocol.Ed25519.torsion_free?/1`), or an empty key id. For `sign_grant/3` it also means the handle did not declare the `:issuer` role. | The handle module implements the callbacks the entry point uses; the handle term is what those callbacks expect; for grants, the key really is the issuer's. | Fix the handle or the key-store connection. It is configuration, never caller input. |
| `:signing_failed` | `sign/2` failed, raised, threw or exited; returned something other than `{:ok, <<_::512>>}`; or returned a signature that does not verify against the public key the handle reported (the wrong-key guard). | Whether `public_key/1` and the identity callbacks describe the same key `sign/2` uses; whether the HSM or KMS call is healthy. | Fix the custody side. A sustained rate of this error is the custody alarm; see [Telemetry](telemetry.md). |
| `{:producer_error, :invalid}` | The protocol package refused to produce or assemble the signed object: a value violated a protocol rule or a bound. Examples: a target URI that is not canonical, an invocation id that is not a canonical UUID, a `cast_arguments` value that is not the protocol's tagged form, a digest of the wrong size, an inverted time window, a key transition to the same key. With protocol 1.0, `sign_grant/3` and `V3.sign_grant/3` also return it for a grant whose selector value (an `equals` value, a `one_of` member or, on `V3`, an `lte`/`gte` bound) holds a float-tagged whole number at any depth, such as `{:float, 2.0}` or `{:float, 0.0}` ([erratum 6](#selector-values-and-erratum-6)). | The input values against the protocol's field rules; `cast_arguments` comes from `BoundedAuthorityProtocol.V1.Json.decode/2`; whole numbers in selectors are `{:integer, n}`. | Fix the input. |

## The input errors

The adapter checks that required fields are present and have the right basic type. The
protocol package checks canonical values and resource limits. Report signing also checks
the holder key and proof issue time against the decoded grant before custody signs.

Each entry point uses its input-shape error for invalid options, refused before any key-handle callback.
Every signing entry point takes its options as a map or as a keyword list, accepts only the keys
its documentation lists, and checks each value's kind. The input atom is returned for an
unknown key (a misspelling such as `role_attestaton:`, or a string key), a present value of
the wrong kind (`proof_id: nil`, `issued_at: "now"`, `bounds: :maximum`), a list that is
not a keyword list with unique atom keys (for example `[:bounds]`, or `:bounds` given
twice), a struct, and any other value such as `nil`, an atom, a number, a tuple or a
binary. A nested `:bounds` value may be a plain map, a keyword list with unique atom keys,
or a `BoundedAuthorityProtocol.V1.Bounds` struct. A malformed `:role_attestation` value is
`:invalid_role_attestation` (see below). Calling an entry point without the options argument
means `%{}`.

| Atom | Meaning | What to check | Fix |
|---|---|---|---|
| `:invalid_report` | The report is not a map; `grant_compact`, `operation`, `method`, `target_uri` or `invocation_id` is missing or not a string; `cast_arguments` is missing or `nil`; `nonce` is neither `nil` nor a string; or `grant_compact` is not a grant of the entry point's contract-major (major 1 for `sign_report/3`, major 3 for `V3.sign_report/3`). For `sign_local_loopback_report/3`, also a missing, empty or non-string `nonce`. | The map against the `report()` (or `local_loopback_report()`) type; the grant's major. | Fix the report fields, or use the entry point that matches the grant. |
| `:holder_key_mismatch` | The thumbprint of the handle's resolved public key differs from the grant's holder thumbprint. | The key handle and the grant presented with the report. | Use the holder key named by the grant. |
| `:grant_window_mismatch` | The proof's effective `:issued_at` is before `nbf` or at or after `exp`. | The configured issue time or the current Unix time, compared with the grant's window. | Use a grant valid at the proof's issue time. |
| `:invalid_anchor` | The input is not a map; `anchor_id`, `chain_id` or `chain_hash` is missing or not a binary; or `sequence` is missing or not a non-negative integer. | The map against `anchor_input()`. | Fix the anchor fields. |
| `:invalid_grant` | The input is not a map; `issuer`, `grant_id` or `holder_thumbprint` is missing or not a binary; `issued_at`, `not_before` or `expires_at` is missing or not an integer; `audiences` is missing, empty, improper or not all strings; or `operations` is missing, empty or not a list. | The map against `grant_input()`. | Fix the grant fields. |
| `:invalid_role_attestation` | The `:role_attestation` option of `sign_grant/3` is malformed (including an explicit `nil`); the protocol package's `BoundedAuthorityProtocol.RoleAttestation.V1.verify_attestation/2` rejected it (attestor signature, subject, self-attestation, window containment, `now` outside `[nbf, exp)`); or the attested role is not `"issuer"`. On the `V3` surface, any `:role_attestation` option. | The compact is a `bap-role-attestation/1` attestation for the handle's own key; the attestor key and its validity window are the ones you trust; `now` is the time you mean. | Fix the attestation or the trusted attestor key. The subject always comes from the handle, never from the option. |
| `:invalid_content_assertion` | The options are invalid (see above), or a `sign_content_assertion/3` input field (`jti`, `iss`, `aud`, `sub`, `profile`, `profile_digest`, `content_digest`, `prev` as binaries; `gen`, `iat`, `nbf`, `exp` as integers) is missing or of the wrong type. | The map against `content_assertion_input()`; the options' shape. | Fix the input or the options. |
| `:invalid_action_approval` | The input map, record, or options have the wrong shape. | The fields and types under [Action approval signing](#action-approval-signing). | Fix the input or the options. |
| `:invalid_transition` | The input is not a map; `transition_id`, `chain_id` or `next_key_id` is missing or not a binary; `effective_at` is missing or not an integer; or `next_public_key` is not a 32-byte binary (major 1) or a 65-byte P-256 point on the curve (`V3`). | The map against `transition_input()`. | Fix the transition fields. |

## The V3 surface

`BoundedAuthorityReportAdapter.V3`'s entry points use the atoms above, with P-256 rules:

- `:invalid_key_handle` when a public key is not a 65-byte uncompressed SEC1 P-256 point
  on the curve (an Ed25519 key included).
- `:signing_failed` also when `sign/2` returns a DER signature or a raw signature whose
  `r` or `s` is out of range. A high-S signature is not an error; the adapter converts it.
- `:invalid_report` when `grant_compact` is not a contract-major-3 grant.
- `:invalid_role_attestation` from `V3.sign_grant/3` whenever `:role_attestation` is
  present in the options: that surface has no role-attestation gate and refuses the option
  rather than ignore it. `V3`'s `grant_sign_error/0` type lists it.

## Selector values and erratum 6

RFC 8785, the canonical JSON every grant is signed over, writes a float-tagged whole number
as an integer: `{:float, 2.0}` becomes `2`, which a verifier decodes as `{:integer, 2}`. The
signed grant would then say something other than what the issuer passed in. The protocol's
erratum 6 closes this: from protocol 1.0, the grant producer refuses any selector value
that holds a float-tagged whole number, at any depth (inside an array or an object) and in
range bounds, and this library's `sign_grant/3` and `V3.sign_grant/3` return
`{:producer_error, :invalid}` before the handle's `sign/2` is called. This library adds no
check of its own; the refusal is the protocol package's.

Pass whole numbers as `{:integer, n}`. A non-integral float such as `{:float, 2.5}` is
unaffected, and so are `:all` selectors. Protocol 0.9.1 and earlier sign these values; a
grant signed that way carries the integer, not the float.

## Where the error types live

Each set is a type on `BoundedAuthorityReportAdapter`: `sign_error/0`,
`anchor_sign_error/0`, `grant_sign_error/0`, `transition_sign_error/0` and
`content_assertion_sign_error/0`, with matching types on `BoundedAuthorityReportAdapter.V3`
for its four signing entry points. The test suite checks the result table against every
public function and its typespec on both surfaces, and the meanings against the error types.

## Local-loopback notes

`sign_local_loopback_report/3` uses `sign_error/0` unchanged. The adapter checks that the
nonce is present and a non-empty string; the protocol package checks the profile's rules.
A nonce over the bounds or not valid UTF-8, and a `target_uri` that is not a canonical
literal-loopback HTTP URI, are `{:producer_error, :invalid}`. The adapter never rewrites
the URI.

## Public-key thumbprint helper

`BoundedAuthorityReportAdapter.public_key_thumbprint/1` is a public-key helper, not a
signing operation. Success is `{:ok, <<_::256>>}`: a raw 32-byte SHA-256 RFC 7638
thumbprint, not a map, hex string or base64url string. It accepts an acceptable raw
32-byte Ed25519 public key or an on-curve 65-byte uncompressed SEC1 P-256 point
(`0x04 || x || y`).

Its only error is `{:error, :invalid}`, for any other input, including an unacceptable
Ed25519 key, a malformed point or a point off the curve. It never returns signing errors,
invokes a key handle or emits signing telemetry. The helper is shared by both suites;
there is no separate `V3.public_key_thumbprint/1`.

## Telemetry and preflight helpers

These public helpers have diagnostic results rather than signing errors. They do not
return `{:ok, map}` or a closed signing error.

| Function | Result |
|---|---|
| `BoundedAuthorityReportAdapter.Telemetry.objects/0` | `[atom()]` |
| `BoundedAuthorityReportAdapter.Telemetry.classes/0` | `[atom()]` |
| `Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.check/3` | `%{fatals: [String.t()], advisories: [String.t()]}` |
| `Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.check/4` | `%{fatals: [String.t()], advisories: [String.t()]}` |
| `Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.shape_report/3` | `String.t() \| nil` |

The telemetry helpers return the documented atom lists without an error result.
The doctor's `check/3` and `check/4` always return both finding lists for their documented
arguments; an empty `:fatals` list means no fatal finding. `check/3` accepts either key
suite; `check/4` can require major 1 or 3. Handle callback failures become findings, not
signing errors. `shape_report/3` returns a report string for an acceptable key of the
requested suite, or `nil` for an invalid key, callback failure or suite mismatch.
These probes run caller-owned callbacks without adding a timeout.

Mix task callbacks follow Mix's command interface. The doctor command exits nonzero on
invalid arguments or fatal findings. The installer operates through Igniter when available
and raises a Mix error when Igniter is absent. See the task documentation and the
[telemetry guide](telemetry.md) for their full contracts.

## Action approval signing

`sign_action_approval/3` returns `{:ok, %{record: bytes, content_assertion: compact}}`
on either suite surface.

- `:invalid_action_approval` covers missing or unexpected fields in the input map or the
  `BoundedAuthorityProtocol.ActionApproval.V1.Record` struct. The adapter requires binaries
  for `:jti`, `:iss`, `:aud` and the record's fields other than `:resources`, and integers
  for `:iat`, `:nbf` and `:exp`. It checks that `:resources` is a proper list of binaries,
  inspecting at most the profile's resource item ceiling. When supplied,
  `:canonicalize_resources` must be a boolean. The `:bounds` and `:record_bounds` options
  accept known ceiling names with integer values in a plain map or a keyword list with
  unique atom keys. The `:bounds` option also accepts a complete
  `BoundedAuthorityProtocol.V1.Bounds` struct.
- `:invalid_key_handle` covers an unavailable snapshot or a malformed snapshot tuple.
  The snapshot must supply `{key_id, public_key, reference}` with a nonempty binary key ID
  and a public key accepted by the selected suite. Ed25519 approval signing requires a
  torsion-free public key.
- `{:producer_error, :invalid}` covers protocol rules for record contents, assertion
  claims and ceiling values. Examples include an empty resource list, too many resources,
  unordered resources without canonicalization, invalid UTF-8, a binary revision digest
  of the wrong width, a key ID that violates the protocol's syntax or byte ceiling, an
  inverted time window and a ceiling outside its permitted range.
- `:signing_failed` covers a provider failure during signing, an invalid signature, or a
  failure to self-verify.

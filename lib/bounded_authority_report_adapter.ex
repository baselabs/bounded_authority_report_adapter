defmodule BoundedAuthorityReportAdapter do
  @moduledoc """
  The Ed25519 signer for the Bounded Authority Protocol: contract-major-1 grants, proofs and
  chain records, and the profile objects that agents, issuers and services sign.

  The protocol package (`BoundedAuthorityProtocol`) produces the exact bytes to sign for
  each protocol object and verifies signed objects, but never signs. This module signs:
  it takes a key handle and the object's fields, asks the protocol package for the signing
  input, signs its `message` through the handle, verifies the signature against the
  handle's public key, and assembles the compact form through the protocol package. Every
  signing entry point shares that path.

  ## Entry points

  | Function | Signs | Custody purpose | Verify with |
  |---|---|---|---|
  | `sign_report/3` | a holder proof over an issuer's grant | `:holder_proof` | `BoundedAuthorityProtocol.V1.check_envelope/2` |
  | `sign_local_loopback_report/3` | a holder proof for a loopback listener | `:loopback_proof` | `BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.check_envelope/2` |
  | `sign_grant/3` | a grant | `:grant` | `BoundedAuthorityProtocol.V1.verify_grant/3` |
  | `sign_anchor/3` | a boundary anchor (chain checkpoint) | `:chain_anchor` | `BoundedAuthorityProtocol.V1.verify_historical_anchor/3` |
  | `sign_key_transition/3` | a key transition (rotation) | `:key_transition` | `BoundedAuthorityProtocol.V1.verify_key_transition/4` |
  | `sign_content_assertion/3` | a content assertion | `:content_assertion` | `BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion/2` |
  | `sign_action_approval/3` | an action approval record and its assertion | `:action_approval` | `BoundedAuthorityProtocol.ActionApproval.V1.verify_eddsa/3` |
  | `sign_offline_grant/3` | a grant with limits for offline use | `:offline_grant` | `BoundedAuthorityProtocol.OfflineGrant.verify_grant/3` |
  | `sign_delegated_grant/3` | a narrower grant from one holder to the next | `:delegated_grant` | `BoundedAuthorityProtocol.Delegation.check_chain/2` |
  | `sign_budget_assertion/3` | the ceiling and total spent under a grant | `:budget_assertion` | `BoundedAuthorityProtocol.BudgetAssertion.verify/3` |
  | `sign_budget_window/3` | an amount allotted to one service for one window | `:budget_window` | `BoundedAuthorityProtocol.BudgetWindow.V1.verify_attestation/2` |
  | `sign_signed_response/3` | an HTTP response to one request | `:signed_response` | `BoundedAuthorityProtocol.SignedResponse.V1.verify_response/2` |
  | `sign_detached_artifact/3` | a holder proof over a file or message | `:artifact_proof` | `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.check_envelope/2` |
  | `sign_query_projection/3` | a holder proof over an effective query | `:artifact_proof` | `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.check_envelope/2` |
  | `sign_permission_answer/3` | an answer to an agent's permission request | `:permission_answer_proof` | `BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.check_envelope/2` |
  | `sign_session_proof/3` | the start of an agent session | `:holder_proof` | `BoundedAuthorityProtocol.SessionBounds.check_session_proof/2` |
  | `sign_enforcement_acknowledgment/3` | how a host enforces a session's limits | `:enforcement_acknowledgment` | `BoundedAuthorityProtocol.SessionBounds.check_enforcement_acknowledgment/2` |
  | `sign_terminal_receipt/3` | the final entry of a federation envelope | `:federation_envelope` | the `agent_blueprint_protocol` package |

  Two modules hold the other contract majors, with the same key-handle behavior:

    * `BoundedAuthorityReportAdapter.V2` signs contract-major-2 grants, proofs and chain
      records with Ed25519 keys. Its grants can limit a number, and the profile functions
      above that take a grant need one from it.
    * `BoundedAuthorityReportAdapter.V3` signs contract-major-3 objects with ES256 and
      P-256 keys. It also signs content assertions and action approvals.

  This module and `V2` accept Ed25519 keys only. `V3` accepts P-256 keys only.

  The function examples continue the [README signing example](readme.html#sign-one-request).
  They use its `MyApp.DevKey` development handle with `{role, name}` references,
  its `BoundedAuthorityProtocol.V1` alias and its `now` time.

  ## The key-handle behavior

  Keep private bytes behind callbacks, never in the opaque handle term. A caller passes a
  `{module(), term()}`
  handle whose module implements the callbacks below; the term is a key reference only
  that module understands. Callbacks may reach a remote custodian (an HSM, a KMS, a key
  server). A callback that raises, throws or exits is contained: the entry point returns
  `{:error, :signing_failed}` for `sign/3` and `{:error, :invalid_key_handle}` for the
  others.

  Callbacks run in the caller's process, one after another, and the adapter sets no
  timeout of its own: a callback that never returns blocks the signing call for as long as
  it waits. Bound every remote call inside the handle (for example the `timeout` of a
  `GenServer.call/3` to your HSM client); the timeout's exit is contained as above.

  Each signer calls `key_snapshot/1` once to obtain the key id, public key, allowed purposes
  and opaque version reference. It checks that the requested purpose is allowed and that
  `BoundedAuthorityReportAdapter.Custody.purpose/1` classifies the bytes under that purpose
  before calling `sign/3`. The custodian applies the same two checks before using the key.
  Derive the holder binding from the captured key with `public_key_thumbprint/1`.

  Key and signature shapes depend on the surface. Under this module and `V2`, public keys are raw
  32-byte Ed25519 keys that pass the protocol's strict acceptance rule
  (`BoundedAuthorityProtocol.Ed25519.acceptable_public_key?/1`), and `sign/3` returns a
  64-byte Ed25519 signature. Action approval signing also requires the snapshot key to be
  torsion free (`BoundedAuthorityProtocol.Ed25519.torsion_free?/1`), the rule approval
  verification applies when it admits the key. Under `BoundedAuthorityReportAdapter.V3`, public keys are
  65-byte uncompressed SEC1 P-256 points (`0x04 || x || y`, checked to be on the curve),
  and `sign/3` returns the 64-byte raw `r || s` form of RFC 7518 §3.4 (a DER signature is
  refused; the adapter converts a high-S signature to low-S).

  The repository has test-only reference handles under `test/support/`; they are not
  shipped in the package. Production handles call your key custody.

  ## Options

  Every signing entry point takes its options as a map or as a keyword list, and the two are the
  same call: `sign_report(report, handle, issued_at: t)` is
  `sign_report(report, handle, %{issued_at: t})`. Each signing entry point accepts only the option
  keys its documentation lists, and checks each value's kind. These are refused with the
  entry point's input error (`:invalid_report`, `:invalid_grant` and so on) before any
  callback is called:

    * an unknown key, including a misspelling (`role_attestaton:`) and a string key
      (`%{"issued_at" => t}`);
    * a present value of the wrong kind (`proof_id: nil`, `issued_at: "now"`,
      `bounds: :maximum`): a present option is never replaced by its default;
    * a list that is not a keyword list with unique atom keys, a struct, and any other
      value that is not a map (`nil`, an atom, a number, a tuple, a binary).

  The rule holds all the way down: a `:bounds` or `:role_attestation` value may itself be a
  map or a keyword list, and a malformed one is refused before any callback. A malformed
  `:role_attestation` value on an issuer function is `:invalid_role_attestation`. Calling an
  entry point without the options argument means `%{}`.

  ## Errors

  Every signing entry point returns `{:ok, map}` or `{:error, reason}`, where `reason` is a closed
  atom or the tuple `{:producer_error, :invalid}`. Errors never carry key material,
  message bytes or input values. Each function's documentation lists its set, and the
  `*_sign_error` types name them. The errors guide explains each one.
  `public_key_thumbprint/1` instead returns `{:ok, <<_::256>>}` or `{:error, :invalid}`.
  Verification is never authorization; execution depends on the verifying service's
  authorization policy.

  ## What this library does not do

    * It is not a general credential verifier. Verifiers use the protocol package
      (`check_envelope/2`, `verify_grant/3`, `verify_historical_anchor/3`,
      `verify_key_transition/4`, `verify_assertion/2`). This library self-verifies signatures
      it produces and can verify an Ed25519 issuer-role attestation against supplied trust.
    * It does not decide who gets a grant, track or revoke grants, or hold or rotate keys.
      That is the job of your authority service and your key custody.
    * It keeps no state. It does not count offline uses, reserve budgets, store nonces or
      install a sandbox. The host that relies on a signed statement does.
    * It does not transport or store anything. It returns compact strings.
  """

  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V1.Json
  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.Ed25519Signer
  alias BoundedAuthorityReportAdapter.ProfileSigner

  @typedoc """
  Caller-owned `{module, reference}` implementing this module's key-handle behavior.
  The reference is opaque to the adapter and should name a custodian key without
  containing private key bytes. Contract-major 1 uses an acceptable raw 32-byte Ed25519
  public key and a 64-byte signature. See the module's "The key-handle behavior" section
  for callbacks, atomic identity snapshots and timeouts.
  """
  @type key_handle :: {module(), term()}

  @typedoc """
  One request bound to an issuer-signed contract-major-1 grant.

  * `:grant_compact` is the grant's compact JWS string, passed through unchanged.
  * `:operation` names a granted operation; `:method` is the HTTP method.
  * `:target_uri` is the canonical HTTPS request URI, without a fragment.
  * `:invocation_id` is a canonical lowercase UUID, unique per invocation.
  * `:cast_arguments` is the tagged `t:BoundedAuthorityProtocol.V1.Json.value/0` obtained
    by decoding the exact raw request body, rather than an ordinary Elixir map.
  * `:nonce` is the verifying service's nonce string, or `nil` when none is required.

  The protocol checks canonical values and bounds; the adapter checks field shapes.
  Verification is never authorization: the verifying service's authorization policy,
  trusted keys, identity binding, replay reservation and revocation state govern execution.
  """
  @type report :: %{
          grant_compact: binary(),
          operation: binary(),
          method: binary(),
          target_uri: binary(),
          invocation_id: binary(),
          cast_arguments: Json.value(),
          nonce: nil | binary()
        }

  @typedoc """
  The fields and request-binding semantics of `t:report/0`, for
  `sign_local_loopback_report/3`. Here `:nonce` must be a non-empty string obtained from
  the listener's challenge. `:target_uri` is a canonical literal-loopback HTTP URI
  (`127.0.0.1` or `[::1]`), rather than HTTPS. This is the explicit
  `bap-application-proof/local-loopback-http/1` profile, not standard DPoP.
  """
  @type local_loopback_report :: %{
          grant_compact: binary(),
          operation: binary(),
          method: binary(),
          target_uri: binary(),
          invocation_id: binary(),
          cast_arguments: Json.value(),
          nonce: binary()
        }

  @typedoc """
  Signed request envelope: `:grant` is the input compact JWS string, unchanged;
  `:proof` is the new holder-signed compact JWS binding that grant and request.
  These are encoded credentials, not verified facts or authorization decisions.
  """
  @type envelope :: %{grant: binary(), proof: binary()}

  @typedoc """
  Checkpoint fields for `sign_anchor/3`.

  * `:anchor_id` uniquely identifies the anchor; `:chain_id` identifies its chain.
    Both are protocol identifier strings.
  * `:sequence` is the non-negative count of chain entries committed by the checkpoint.
  * `:chain_hash` is the raw 32-byte SHA-256 chain hash, not hex or base64url.
    Sequence zero uses the all-zero hash; a later sequence requires a nonzero hash.

  The key id and fingerprint come from the handle's atomic `key_snapshot/1` snapshot;
  the timestamp comes from `t:anchor_opts/0`.
  """
  @type anchor_input :: %{
          anchor_id: binary(),
          chain_id: binary(),
          sequence: non_neg_integer(),
          chain_hash: binary()
        }

  @typedoc """
  Signed checkpoint result. `:anchor` is the compact JWS string produced by
  `sign_anchor/3`, with the handle-resolved key identity and the supplied chain fields.
  """
  @type anchor_compact :: %{anchor: binary()}

  @typedoc """
  Options schema for both holder-proof signing functions. All keys are optional.

  * `:bounds` supplies `BoundedAuthorityProtocol.V1.Bounds` or a map of limit overrides
    to the producer and assembler. Default `%{}` uses protocol maximums. Bound names,
    units and maximum values are defined by `BoundedAuthorityProtocol.V1.Bounds`.
  * `:issued_at` sets proof `iat` in integer Unix seconds; default: current system time.
  * `:proof_id` sets proof `jti` to a protocol identifier string; default: fresh UUID v4.

  Every options type describes a map schema. Functions also accept the same keys as
  keyword lists with unique atom keys, including nested options. Unknown keys, structs
  and invalid values are refused, never silently replaced with defaults.
  """
  @type opts :: %{
          optional(:bounds) => BoundedAuthorityProtocol.V1.Bounds.t() | map(),
          optional(:issued_at) => integer(),
          optional(:proof_id) => binary()
        }

  @typedoc """
  Checkpoint options. Optional `:bounds` has the semantics in `t:opts/0`.
  Optional `:anchored_at` sets the checkpoint timestamp in integer Unix seconds,
  defaulting to current system time. Also accepted as a keyword list.
  """
  @type anchor_opts :: %{
          optional(:bounds) => BoundedAuthorityProtocol.V1.Bounds.t() | map(),
          optional(:anchored_at) => integer()
        }

  @typedoc """
  Closed holder-proof error union. `:invalid_report` means malformed report fields,
  a mismatched grant major, an invalid nonce shape or invalid options.
  `:invalid_key_handle` means a missing, failed or malformed key callback/identity.
  `:holder_key_mismatch` and `:grant_window_mismatch` mean the grant names a different
  holder key or the proof's issue time is outside the grant window.
  `:operation_mismatch` and `:selector_mismatch` mean the grant does not name the
  operation or the arguments do not satisfy that operation's selectors.
  `:signing_failed` means a failed signing callback, a non-64-byte signature or failure
  of the wrong-key signature self-check. `{:producer_error, :invalid}` means a protocol
  producer or assembler refused a canonical value or resource limit. These errors carry
  no input values; the Errors guide expands the shared meanings.
  """
  @type sign_error ::
          :invalid_report
          | :holder_key_mismatch
          | :grant_window_mismatch
          | :operation_mismatch
          | :selector_mismatch
          | :invalid_key_handle
          | :signing_failed
          | {:producer_error, :invalid}

  @typedoc """
  Closed checkpoint error union. `:invalid_anchor` means malformed fields or options.
  `:invalid_key_handle`, `:signing_failed` and `{:producer_error, :invalid}` have the
  shared meanings in `t:sign_error/0`. Protocol refusals include a chain hash of the
  wrong width and an invalid sequence/hash relationship.
  """
  @type anchor_sign_error ::
          :invalid_anchor
          | :invalid_key_handle
          | :signing_failed
          | {:producer_error, :invalid}

  @typedoc """
  Issuer-side grant fields for `sign_grant/3`.

  * `:issuer` identifies the issuer; `:grant_id` uniquely identifies the grant.
  * `:audiences` is a non-empty list of verifying-service audience strings.
  * `:issued_at`, `:not_before` and `:expires_at` are integer Unix seconds (`iat`, `nbf`,
    `exp`); the protocol checks ordering and uses exclusive expiry.
  * `:holder_thumbprint` is the raw 32-byte RFC 7638 SHA-256 thumbprint of the holder key,
    not the public key or its hex/base64url encoding.
  * `:operations` is a non-empty list of `BoundedAuthorityProtocol.V1.Operation` structs
    with unique names and major-1 selectors (`:all`, `:equals`, `:one_of`).

  The issuer key id comes from `key_snapshot/1`, never from input fields.
  Selector values use tagged JSON; whole numbers must use `{:integer, n}`.
  """
  @type grant_input :: %{
          issuer: binary(),
          grant_id: binary(),
          audiences: [binary()],
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          holder_thumbprint: binary(),
          operations: [BoundedAuthorityProtocol.V1.Operation.t()]
        }

  @typedoc """
  Issuer-side options. Optional `:bounds` has the semantics in `t:opts/0`.
  Optional `:role_attestation` enables the Ed25519 issuer-role gate and contains:

  * `:compact`, the role-attestation compact JWS string;
  * `:attestor`, an already-trusted `BoundedAuthorityProtocol.V1.HistoricalPublicKey`
    with its key id, raw 32-byte Ed25519 public key and validity interval in Unix seconds;
  * optional `:now`, the evaluation time in integer Unix seconds, defaulting to current
    system time. This is a trust input, not a grant timestamp.

  The attestation must name the handle-resolved subject key and the `"issuer"` role.
  Both levels accept maps or keyword lists. Unknown nested keys and explicit `nil`
  are refused with `:invalid_role_attestation`.
  """
  @type grant_opts :: %{
          optional(:bounds) => BoundedAuthorityProtocol.V1.Bounds.t() | map(),
          optional(:role_attestation) => %{
            optional(:now) => integer(),
            compact: binary(),
            attestor: BoundedAuthorityProtocol.V1.HistoricalPublicKey.t()
          }
        }

  @typedoc """
  Signed grant result. `:grant` is the issuer-signed compact JWS string, ready for a
  holder report's `:grant_compact`. Signing does not select trusted issuer keys or
  implement the verifying service's authorization policy.
  """
  @type grant_compact :: %{grant: binary()}

  @typedoc """
  Closed issuer-side error union. `:invalid_grant` means malformed fields or options.
  `:invalid_role_attestation` means a malformed or refused attestation, including wrong
  subject, role, trusted attestor or validity interval. `:invalid_key_handle` also covers
  a snapshot that lacks `:grant`.
  `:signing_failed` and `{:producer_error, :invalid}` have the meanings in `t:sign_error/0`;
  protocol refusals include invalid windows, digests and selectors.
  """
  @type grant_sign_error ::
          :invalid_grant
          | :invalid_key_handle
          | :invalid_role_attestation
          | :signing_failed
          | {:producer_error, :invalid}

  @typedoc """
  Successor-key fields for `sign_key_transition/3`.

  * `:transition_id` uniquely identifies this transition; `:chain_id` identifies the chain.
  * `:effective_at` is the transition time in integer Unix seconds.
  * `:next_key_id` is the successor's identifier string.
  * `:next_public_key` is its raw 32-byte Ed25519 public key, not a JWK or encoded string.

  The current key id and public key come from `key_snapshot/1`; that key signs.
  The protocol requires a valid successor distinct from the current key.
  """
  @type transition_input :: %{
          transition_id: binary(),
          chain_id: binary(),
          effective_at: integer(),
          next_key_id: binary(),
          next_public_key: binary()
        }

  @typedoc """
  Transition options. Optional `:bounds` has the semantics in `t:opts/0`.
  No clock or identity override is accepted. Also accepted as a keyword list.
  """
  @type transition_opts :: %{
          optional(:bounds) => BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }

  @typedoc """
  Signed rotation result. `:key_transition` is the compact JWS string signed by the
  retiring key and naming its successor; it does not rotate the custodian's keys.
  """
  @type transition_compact :: %{key_transition: binary()}

  @typedoc """
  Closed transition error union. `:invalid_transition` means malformed fields,
  a successor key of the wrong width or invalid options. `:invalid_key_handle`,
  `:signing_failed` and `{:producer_error, :invalid}` have the meanings in `t:sign_error/0`;
  the protocol also refuses a successor equal to the current key.
  """
  @type transition_sign_error ::
          :invalid_transition
          | :invalid_key_handle
          | :signing_failed
          | {:producer_error, :invalid}

  @typedoc """
  Standalone content-assertion payload for `sign_content_assertion/3`.

  * `:jti` uniquely identifies the assertion; `:iss` identifies the issuer; `:aud` names
    its audience; `:sub` identifies the lineage subject; `:profile` identifies the semantic
    profile. These are protocol identifier strings, not content bytes.
  * `:profile_digest` is the raw 32-byte SHA-256 digest committing the semantic profile;
    `:content_digest` is the raw 32-byte SHA-256 digest of the exact content bytes.
  * `:gen` is the positive lineage generation, starting at 1. `:prev` is the raw 32-byte
    predecessor assertion digest, or 32 zero bytes at generation 1.
  * `:iat`, `:nbf` and `:exp` are integer Unix seconds: issued-at, not-before and exclusive
    expiry. The protocol checks the interval and first-generation predecessor rule.

  The signing key id comes from `key_snapshot/1`. The adapter does not read content,
  interpret profiles, verify lineage or authorize execution.
  """
  @type content_assertion_input :: %{
          jti: binary(),
          iss: binary(),
          aud: binary(),
          sub: binary(),
          profile: binary(),
          profile_digest: binary(),
          content_digest: binary(),
          gen: integer(),
          prev: binary(),
          iat: integer(),
          nbf: integer(),
          exp: integer()
        }

  @typedoc """
  Content-assertion options. Optional `:bounds` has the semantics in `t:opts/0`;
  no other key is accepted. Also accepted as a keyword list.
  """
  @type content_assertion_opts :: %{
          optional(:bounds) => BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }

  @typedoc """
  Signed assertion result. `:content_assertion` is a compact JWS string for the
  standalone Ed25519 content-assertion profile, not a grant or request envelope.
  """
  @type content_assertion_compact :: %{content_assertion: binary()}

  @typedoc """
  Closed content-assertion error union. `:invalid_content_assertion` means malformed
  payload fields or options. `:invalid_key_handle`, `:signing_failed` and
  `{:producer_error, :invalid}` have the meanings in `t:sign_error/0`; protocol refusals
  include wrong digest widths, predecessor rules and invalid windows.
  """
  @type content_assertion_sign_error ::
          :invalid_content_assertion
          | :invalid_key_handle
          | :signing_failed
          | {:producer_error, :invalid}

  @doc """
  Signs a holder proof that binds an issuer-signed grant to one request.

  Returns `{:ok, %{grant: grant_compact, proof: proof_compact}}`. The grant is
  `report.grant_compact`, passed through unchanged; this function never signs a grant.
  The proof is signed through the holder's key handle and binds the grant (by hash), the
  request method, target URI, invocation id, operation, arguments (by digest) and nonce.
  A verifier checks the pair with `BoundedAuthorityProtocol.V1.check_envelope/2`.

  Before calling `sign/3`, the adapter compares the grant's holder thumbprint with
  the resolved public key, checks the proof's issue time against the grant window, and
  checks that the grant names the operation and that the arguments satisfy its selectors.
  Issuer trust, verification time and current revocation remain verifier and host checks.

  ## Parameters

    * `report`: a map with:
      * `:grant_compact`: the issuer-signed contract-major-1 grant, as a compact string.
        A grant of another major is refused.
      * `:operation`: the operation name the grant authorizes.
      * `:method`: the HTTP method, for example `"POST"`.
      * `:target_uri`: the canonical HTTPS URI of the request.
      * `:invocation_id`: a canonical lowercase UUID, unique per request.
      * `:cast_arguments`: the request body in the protocol's tagged form, from
        `BoundedAuthorityProtocol.V1.Json.decode/2` of the raw body bytes. Not `nil`.
      * `:nonce`: the request nonce as a string, or `nil` when the verifier does not
        require one.
    * `key_handle`: the holder's `{module, term}` handle; calls `key_snapshot/1` and `sign/3`.
    * `opts`: a map or a keyword list (see "Options" in the module documentation):
      * `:bounds`: resource limits passed unchanged to the protocol package's producer
        and assembler; default `%{}`, the protocol's maximums.
      * `:issued_at`: the proof's `iat` in Unix seconds; default
        `System.system_time(:second)`. Set it when the verifier's evaluation time is far
        from the wall clock (tests, offline flows).
      * `:proof_id`: the proof's `jti`; default a fresh UUID v4.

  ## Errors

    * `:invalid_report`: `report` is not a map, a required field is missing or not a
      string, `cast_arguments` is `nil`, the nonce is neither `nil` nor a string,
      `grant_compact` is not a contract-major-1 grant, or `opts` is invalid (see "Options"
      in the module documentation).
    * `:invalid_key_handle`: the handle is not a `{module, term}` pair, or `key_snapshot/1`
      failed or returned something other than an acceptable 32-byte Ed25519 key.
    * `:holder_key_mismatch`: the handle's public key does not match the grant's holder thumbprint.
    * `:grant_window_mismatch`: the proof's issue time is outside the grant's
      validity window, from `nbf` (inclusive) to `exp` (exclusive).
    * `:operation_mismatch`: the grant does not name the report's operation.
    * `:selector_mismatch`: the cast arguments do not satisfy the selectors of the
      grant's operation.
    * `:signing_failed`: `sign/3` failed, returned something other than
      `{:ok, <<_::512>>}`, or returned a signature that does not verify against the
      handle's public key.
    * `{:producer_error, :invalid}`: the protocol package refused the proof, for example
      a target URI that is not canonical HTTPS, an invocation id that is not a canonical
      UUID, or a value over the bounds.

  ## Example

  ```elixir
  {:ok, cast_arguments} = V1.Json.decode(~s({"document":"minutes-2026-10-02.pdf"}))

  report = %{
    grant_compact: grant,
    operation: "archive_document",
    method: "POST",
    target_uri: "https://records.example/archive",
    invocation_id: "4b5c6d7e-8f90-4a1b-9c2d-3e4f5a6b7c8d",
    cast_arguments: cast_arguments,
    nonce: "nonce-archive-2"
  }

  {:ok, %{grant: ^grant, proof: proof}} =
    BoundedAuthorityReportAdapter.sign_report(report, holder, %{issued_at: now})

  BoundedAuthorityReportAdapter.sign_report(%{report | grant_compact: "not.a.grant"}, holder)
  #=> {:error, :invalid_report}
  ```
  """
  @spec sign_report(report(), key_handle(), opts() | keyword()) ::
          {:ok, envelope()} | {:error, sign_error()}
  def sign_report(report, key_handle, opts \\ %{}),
    do: Ed25519Signer.report(report, key_handle, opts, V1)

  @doc """
  Signs a holder proof for a development listener on the literal loopback interface.

  This is the signer for the protocol's local-loopback HTTP profile
  (`bap-application-proof/local-loopback-http/1`, protected `typ: "ba+loopback-proof"`).
  It returns the same `{:ok, %{grant: grant, proof: proof_compact}}` shape as
  `sign_report/3`, and a verifier checks it with
  `BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.check_envelope/2`.
  The two proof families reject each other's bytes: the standard `check_envelope/2`
  rejects a loopback proof, and the loopback verifier rejects a standard proof.

  Loopback HTTP is plain HTTP: it has no confidentiality and no server authentication,
  and it is not a substitute for HTTPS. The verifier (the listener) owns the nonce,
  replay protection and the expected target. Choosing this profile is choosing this
  function: there is no profile option on `sign_report/3`, and nothing is inferred from
  the URI, headers or environment.

  ## Parameters

  The same as `sign_report/3`, with two differences:

    * `:nonce` is required: a non-empty string, normally the listener's single-use
      challenge.
    * `:target_uri` must be a canonical literal-loopback HTTP URI:
      `http://127.0.0.1[:port]/path` or `http://[::1][:port]/path`, with a decimal port,
      no `:80`, a lowercase scheme and a normalized path. The URI is passed to the
      protocol package unchanged, and any other form (`localhost`, other `127.0.0.0/8`
      addresses, numeric or mapped forms, userinfo, queries, fragments, `https`) is
      refused. Nothing is rewritten.

  Options are the same as `sign_report/3`'s.

  ## Errors

    * `:invalid_report`: as for `sign_report/3`, or the nonce is missing, empty or not a
      string.
    * `:invalid_key_handle`, `:holder_key_mismatch`, `:grant_window_mismatch`,
      `:operation_mismatch`, `:selector_mismatch` and `:signing_failed`: as for
      `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused the proof: a target
      URI that is not a canonical literal-loopback HTTP URI, a nonce over the bounds or
      not valid UTF-8, or another value over the bounds.

  ## Example

  ```elixir
  {:ok, %{grant: tool_grant}} =
    BoundedAuthorityReportAdapter.sign_grant(
      %{
        issuer: "https://issuer.example",
        grant_id: "urn:example:grant:local-tools-1",
        audiences: ["https://tools.example"],
        issued_at: now,
        not_before: now,
        expires_at: now + 3600,
        holder_thumbprint: holder_thumbprint,
        operations: [%V1.Operation{name: "run_local_tool", selectors: [:all]}]
      },
      issuer
    )

  report = %{
    grant_compact: tool_grant,
    operation: "run_local_tool",
    method: "POST",
    target_uri: "http://127.0.0.1:4000/tools/summarize",
    invocation_id: "5c6d7e8f-9a0b-4c1d-8e2f-3a4b5c6d7e8f",
    cast_arguments: {:object, [{"file", {:string, "notes.txt"}}]},
    nonce: "listener-challenge-1"
  }

  {:ok, %{proof: _proof}} = BoundedAuthorityReportAdapter.sign_local_loopback_report(report, holder)

  BoundedAuthorityReportAdapter.sign_local_loopback_report(
    %{report | target_uri: "http://localhost:4000/tools/summarize"},
    holder
  )
  #=> {:error, {:producer_error, :invalid}}
  ```
  """
  @doc since: "0.5.0"
  @spec sign_local_loopback_report(local_loopback_report(), key_handle(), opts() | keyword()) ::
          {:ok, envelope()} | {:error, sign_error()}
  def sign_local_loopback_report(report, key_handle, opts \\ %{}),
    do: Ed25519Signer.local_loopback_report(report, key_handle, opts)

  @doc """
  Signs a boundary anchor: a signed checkpoint of an append-only chain (an audit log, for
  example), naming the chain, a sequence number and the hash of the chain so far.

  Returns `{:ok, %{anchor: anchor_compact}}`. A verifier checks it with
  `BoundedAuthorityProtocol.V1.verify_historical_anchor/3`.

  The signed header names the signing key by its id and fingerprint. Both come from the
  handle's `key_snapshot/1`, read once together with the public key; a key id or public
  key in the input is ignored. So an anchor cannot name one key while being signed by
  another: if `sign/3` signs with a different key than the snapshot names, the signature
  check fails and the result is `{:error, :signing_failed}`. Whether the key id names
  that key in your registry is for the verifier to check, through the
  `BoundedAuthorityProtocol.V1.HistoricalPublicKey` it trusts.

  ## Parameters

    * `anchor_input`: a map with `:anchor_id` (string), `:chain_id` (string),
      `:sequence` (a non-negative integer) and `:chain_hash` (the raw 32-byte chain hash;
      all zeros only at sequence 0).
    * `key_handle`: the chain key's handle; calls `key_snapshot/1` and `sign/3`.
    * `opts`: a map or a keyword list (see "Options" in the module documentation):
      * `:anchored_at`: the anchor's timestamp in Unix seconds; default
        `System.system_time(:second)`. It must fall inside the key's validity window at
        verification.
      * `:bounds`: resource limits passed unchanged to the protocol package; default
        `%{}`.

  ## Errors

    * `:invalid_anchor`: `anchor_input` is not a map, a field is missing or of the
      wrong basic type, or `opts` is invalid (see "Options" above).
    * `:invalid_key_handle`: the handle is not a `{module, term}` pair, has no
      `key_snapshot/1`, or returned an empty key id or a public key that is not an
      acceptable 32-byte Ed25519 key.
    * `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused the anchor, for
      example a `chain_hash` that is not 32 bytes or an all-zero hash at a nonzero
      sequence.

  ## Example

  ```elixir
  chain_key = {MyApp.DevKey, {:holder, "audit-chain-key-1"}}

  {:ok, %{anchor: _anchor}} =
    BoundedAuthorityReportAdapter.sign_anchor(
      %{
        anchor_id: "urn:example:anchor:audit-log-42",
        chain_id: "urn:example:chain:audit-log",
        sequence: 42,
        chain_hash: :crypto.hash(:sha256, "audit log entries 1 through 42")
      },
      chain_key,
      %{anchored_at: now}
    )

  BoundedAuthorityReportAdapter.sign_anchor(%{anchor_id: "urn:example:anchor:43"}, chain_key)
  #=> {:error, :invalid_anchor}
  ```
  """
  @spec sign_anchor(anchor_input(), key_handle(), anchor_opts() | keyword()) ::
          {:ok, anchor_compact()} | {:error, anchor_sign_error()}
  def sign_anchor(anchor_input, key_handle, opts \\ %{}),
    do: Ed25519Signer.anchor(anchor_input, key_handle, opts, V1)

  @doc """
  Signs a grant: the issuer's statement that one holder key may perform the listed
  operations, for the listed audiences, within a time window.

  Returns `{:ok, %{grant: grant_compact}}`. A verifier checks it with
  `BoundedAuthorityProtocol.V1.verify_grant/3`, or together with a holder proof from
  `sign_report/3` through `BoundedAuthorityProtocol.V1.check_envelope/2`.

  The immutable signing version must allow `:grant`. The grant's `kid` header comes from
  that snapshot. Keep grant signing keys in issuer custody and configure trusted issuer
  keys independently at the verifier.

  ## The role-attestation gate (optional)

  With the `:role_attestation` option, the issuer role must also be backed by a role
  attestation (`bap-role-attestation/1`) signed by an attestor the caller trusts. The
  function calls `BoundedAuthorityProtocol.RoleAttestation.V1.verify_attestation/2` with
  the subject taken from the handle's `key_snapshot/1` result, never from the option,
  so a handle cannot present another key's attestation. The protocol package checks the
  attestor's signature, the subject, that the attestor is not attesting its own key, that
  the attestation's window lies inside the attestor key's validity window, and that
  `now` falls in `[nbf, exp)`. This function then requires the attested role to be
  `"issuer"`. All of it happens before `sign/3` is called. Without the option, the
  signing version must allow `:grant`.

  ## Parameters

    * `grant_input`: a map with `:issuer` (string), `:grant_id` (string), `:audiences`
      (a non-empty list of strings), `:issued_at`, `:not_before` and `:expires_at`
      (integers, Unix seconds), `:holder_thumbprint` (the holder key's raw 32-byte
      RFC 7638 thumbprint) and `:operations` (a non-empty list of
      `BoundedAuthorityProtocol.V1.Operation` structs). The protocol package checks the
      values: identifier grammar, a coherent time window, unique operation names.
    * `key_handle`: the issuer's handle; calls `key_snapshot/1` and `sign/3`.
    * `opts`: a map or a keyword list (see "Options" in the module documentation):
      * `:bounds`: resource limits passed unchanged to the protocol package; default
        `%{}`, the protocol's maximums.
      * `:role_attestation`: `%{compact: binary(), attestor:
        BoundedAuthorityProtocol.V1.HistoricalPublicKey.t(), now: integer()}`: the
        attestation compact, the trusted attestor key with its validity window, and the
        evaluation time in Unix seconds (default `System.system_time(:second)`). `:now`
        is a trust input: it decides which instant the attestation must cover, so a
        caller that chooses a past `:now` accepts an attestation that has since expired.
        Given as a map or a keyword list. Any other key in it (a misspelled `:now`, a
        caller-supplied subject) is refused with `:invalid_role_attestation` before any
        callback: the subject always comes from the handle's `key_snapshot/1`.

  ## Errors

    * `:invalid_grant`: `grant_input` is not a map, a field is missing or of the wrong
      basic type (including an empty or improper `:audiences` list or an empty
      `:operations` list), or `opts` is invalid (see "Options" above).
    * `:invalid_key_handle`: the handle is not a `{module, term}` pair, has no
      `key_snapshot/1`, or returned a malformed snapshot or one that lacks `:grant`.
    * `:invalid_role_attestation`: the option is malformed (including an explicit
      `nil`; refused before any callback), the protocol package rejected the attestation, or the attested role is not
      `"issuer"`.
    * `:signing_failed`: `sign/3` failed, returned something other than a 64-byte
      signature, or returned a signature that does not verify against the snapshot's
      public key.
    * `{:producer_error, :invalid}`: the protocol package refused the grant, for example
      an inverted time window or a `holder_thumbprint` that is not 32 bytes. With protocol
      1.0 (erratum 6), it also refuses a selector value that holds a float-tagged whole
      number at any depth, such as `{:equals, ["quantity"], {:float, 2.0}}` or a `one_of`
      member `{:float, 0.0}`: RFC 8785 writes `2.0` as `2`, which a verifier decodes as an
      integer, so the grant would not say what the issuer meant. Use `{:integer, 2}`; a
      non-integral float such as `{:float, 2.5}` is unaffected. Protocol 0.9.1 signs these
      values. The refusal comes before `sign/3`.

  ## Example

  ```elixir
  grant_input = %{
    issuer: "https://issuer.example",
    grant_id: "urn:example:grant:archive-2",
    audiences: ["https://records.example"],
    issued_at: now,
    not_before: now,
    expires_at: now + 3600,
    holder_thumbprint: holder_thumbprint,
    operations: [%V1.Operation{name: "archive_document", selectors: [:all]}]
  }

  {:ok, %{grant: new_grant}} = BoundedAuthorityReportAdapter.sign_grant(grant_input, issuer)

  {:ok, {_, issuer_public_key, _, _}} = MyApp.DevKey.key_snapshot({:issuer, "issuer-key-1"})

  {:ok, _grant_facts} =
    V1.verify_grant(
      new_grant,
      %V1.TrustedIssuer{key_id: "issuer-key-1", public_key: issuer_public_key},
      %V1.ExpectedGrant{
        issuer: "https://issuer.example",
        audience: "https://records.example",
        evaluation_time: now,
        clock_skew: 60,
        bounds: V1.Bounds.maximum()
      }
    )

  BoundedAuthorityReportAdapter.sign_grant(grant_input, holder)
  #=> {:error, :invalid_key_handle}
  ```
  """
  @spec sign_grant(grant_input(), key_handle(), grant_opts() | keyword()) ::
          {:ok, grant_compact()} | {:error, grant_sign_error()}
  def sign_grant(grant_input, key_handle, opts \\ %{}),
    do: Ed25519Signer.grant(grant_input, key_handle, opts, V1)

  @doc """
  Signs a key transition: the retiring key's signed statement naming its successor.

  Returns `{:ok, %{key_transition: compact}}`. A verifier checks it with
  `BoundedAuthorityProtocol.V1.verify_key_transition/4`.

  The current (retiring) key's id and public key come from the handle's `key_snapshot/1`,
  read once; `:current_key_id` or `:current_public_key` in the input is ignored. The
  successor's id and public key come from the input. Like `sign_anchor/3`, this function
  checks no role: the signature by the current key is what makes the transition
  authentic, and the verifier decides whether it trusts that key.

  ## Parameters

    * `transition_input`: a map with `:transition_id` (string), `:chain_id` (string),
      `:effective_at` (integer, Unix seconds), `:next_key_id` (string) and
      `:next_public_key` (the successor's raw 32-byte Ed25519 public key).
    * `key_handle`: the current key's handle; calls `key_snapshot/1` and `sign/3`.
    * `opts`: a map or a keyword list (see "Options" in the module documentation) with
      `:bounds`, passed unchanged to the protocol package; default `%{}`.

  ## Errors

    * `:invalid_transition`: `transition_input` is not a map, a field is missing or of
      the wrong basic type, `:next_public_key` is not 32 bytes, or `opts` is invalid (see
      "Options" in the module documentation).
    * `:invalid_key_handle`: as for `sign_anchor/3`.
    * `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused the transition, for
      example a successor key equal to the current key.

  ## Example

  ```elixir
  current_key = {MyApp.DevKey, {:holder, "audit-chain-key-1"}}
  {:ok, {_, next_public_key, _, _}} = MyApp.DevKey.key_snapshot({:holder, "audit-chain-key-2"})

  transition = %{
    transition_id: "urn:example:transition:audit-log-1",
    chain_id: "urn:example:chain:audit-log",
    effective_at: now,
    next_key_id: "audit-chain-key-2",
    next_public_key: next_public_key
  }

  {:ok, %{key_transition: _compact}} =
    BoundedAuthorityReportAdapter.sign_key_transition(transition, current_key)

  {:ok, {_, current_public_key, _, _}} = MyApp.DevKey.key_snapshot({:holder, "audit-chain-key-1"})

  BoundedAuthorityReportAdapter.sign_key_transition(
    %{transition | next_public_key: current_public_key},
    current_key
  )
  #=> {:error, {:producer_error, :invalid}}
  ```
  """
  @spec sign_key_transition(transition_input(), key_handle(), transition_opts() | keyword()) ::
          {:ok, transition_compact()} | {:error, transition_sign_error()}
  def sign_key_transition(transition_input, key_handle, opts \\ %{}),
    do: Ed25519Signer.key_transition(transition_input, key_handle, opts, V1)

  @doc """
  Signs a content assertion: a standalone statement binding the SHA-256 digest of exact
  content bytes to an issuer, an audience, a lineage subject, a semantic profile, a
  validity window and a predecessor.

  Returns `{:ok, %{content_assertion: compact}}`. A consumer checks it with
  `BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion/2`, supplying the
  trusted key, the expected context and the digest of the bytes it holds. The assertion
  grants nothing; it says only that this key signed this digest under these terms.

  The protected key id comes from the handle's `key_snapshot/1`, read once with the
  public key; an identity field in the input is ignored. This function does not read
  the content, interpret the profile, check a predecessor or consult a role. The
  protocol package checks the values (digest sizes, the first-in-lineage rule, the time
  window) when it produces the signing input.

  ## Parameters

    * `assertion_input`: a map with `:jti`, `:iss`, `:aud`, `:sub` and `:profile`
      (strings), `:profile_digest` and `:content_digest` (raw 32-byte SHA-256 digests;
      compute the content digest with
      `BoundedAuthorityProtocol.ContentAssertion.V1.content_digest/2`), `:gen` (the
      position in the lineage, 1 for the first), `:prev` (the previous assertion's
      digest, or 32 zero bytes when `gen` is 1), and `:iat`, `:nbf` and `:exp`
      (integers, Unix seconds).
    * `key_handle`: the signer's handle; calls `key_snapshot/1` and `sign/3`.
    * `opts`: a map or a keyword list with `:bounds`, passed unchanged to the protocol
      package; default `%{}`. As with every signing entry point, any other `opts` value
      (including a struct) is an error.

  ## Errors

    * `:invalid_content_assertion`: `opts` is invalid (see "Options" in the module
      documentation), or `assertion_input` is not a map or has a field that is missing or of
      the wrong basic type.
    * `:invalid_key_handle`: as for `sign_anchor/3`.
    * `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused the assertion, for
      example a digest that is not 32 bytes, a nonzero `prev` at `gen: 1`, or an
      inverted window.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.ContentAssertion

  {:ok, content_digest} = ContentAssertion.V1.content_digest("2026 field survey, final", %{})

  input = %{
    jti: "urn:example:assertion:survey-1",
    iss: "urn:example:research-group",
    aud: "urn:example:journal",
    sub: "urn:example:dataset:field-survey",
    profile: "urn:example:profile:survey/1",
    profile_digest: :crypto.hash(:sha256, "survey profile, version 1"),
    content_digest: content_digest,
    gen: 1,
    prev: <<0::256>>,
    iat: now,
    nbf: now,
    exp: now + 3600
  }

  signer = {MyApp.DevKey, {:holder, "research-key-1"}}

  {:ok, %{content_assertion: _compact}} =
    BoundedAuthorityReportAdapter.sign_content_assertion(input, signer)

  BoundedAuthorityReportAdapter.sign_content_assertion(input, signer, [:bounds])
  #=> {:error, :invalid_content_assertion}
  ```
  The `bap-action-approval/1` profile is produced only by `sign_action_approval/3`.

  """
  @spec sign_content_assertion(
          content_assertion_input(),
          key_handle(),
          content_assertion_opts() | keyword()
        ) ::
          {:ok, content_assertion_compact()} | {:error, content_assertion_sign_error()}
  def sign_content_assertion(assertion_input, key_handle, opts \\ %{}),
    do: Ed25519Signer.content_assertion(assertion_input, key_handle, opts)

  @typedoc "The typed record, assertion identifiers and explicit Unix-second window for one approval."
  @type action_approval_input :: %{
          record: BoundedAuthorityProtocol.ActionApproval.V1.Record.t(),
          jti: binary(),
          iss: binary(),
          aud: binary(),
          iat: integer(),
          nbf: integer(),
          exp: integer()
        }

  @typedoc "Optional protocol bounds, record ceilings, and explicit resource-set canonicalization."
  @type action_approval_opts :: %{
          optional(:bounds) => BoundedAuthorityProtocol.V1.Bounds.t() | map() | keyword(),
          optional(:record_bounds) =>
            BoundedAuthorityProtocol.ActionApproval.V1.record_bounds() | keyword(),
          optional(:canonicalize_resources) => boolean()
        }

  @typedoc "Exact canonical record bytes paired with the content assertion that signs their digest."
  @type action_approval_compact :: %{record: binary(), content_assertion: binary()}

  @typedoc "Closed input, custody, signing and protocol errors for an action approval."
  @type action_approval_sign_error ::
          :invalid_action_approval
          | :invalid_key_handle
          | :signing_failed
          | {:producer_error, :invalid}

  @doc """
  Signs one action approval record with the Ed25519 content-assertion profile.

  Supply the prepared record, unique assertion ID, enrolled issuer, executing host audience and
  an explicit validity window. The protocol encodes the record and the signer binds its
  exact bytes and request ID to a fresh assertion. The approver role uses a plain
  signing-backend signature. The host determines whether approval is required and which roles
  qualify. Verify the returned bytes with
  `BoundedAuthorityProtocol.ActionApproval.V1.verify_eddsa/3`.

  The handle supplies one immutable signing reference and a torsion-free Ed25519 public key
  through `c:key_snapshot/1`. The version must allow `:action_approval`.
  Pass `:bounds` and `:record_bounds` to tighten ceilings.
  Resources must already be in strict UTF-8 byte order unless `canonicalize_resources: true`
  explicitly requests sorting and deduplication. The default options are empty.

  Malformed options and missing, unexpected or wrongly typed fields in the input
  or record return `{:error, :invalid_action_approval}` before reading the key snapshot.
  The protocol checks record values, assertion claim values and ceilings. A producer
  refusal returns `{:error, {:producer_error, :invalid}}`.

  ```elixir
  alias BoundedAuthorityProtocol.ActionApproval.V1, as: Approval

  approver = {MyApp.DevKey, {:reviewer, "reviewer-key-1"}}

  record = %Approval.Record{
    request_id: "catalog-update-1",
    revision_digest: :crypto.hash(:sha256, "prepared catalog revision"),
    subject: "catalog",
    action: "publish",
    resources: ["catalog-index", "catalog-summary"],
    approver_role: "editor"
  }

  {:ok, %{record: record_bytes, content_assertion: _compact}} =
    BoundedAuthorityReportAdapter.sign_action_approval(
      %{record: record, jti: "approval-1", iss: "editor-1", aud: "catalog-service",
        iat: now, nbf: now, exp: now + 60},
      approver
    )

  {:ok, ^record} = Approval.decode_record(record_bytes)
  ```
  """
  @spec sign_action_approval(
          action_approval_input(),
          key_handle(),
          action_approval_opts() | keyword()
        ) ::
          {:ok, action_approval_compact()} | {:error, action_approval_sign_error()}
  def sign_action_approval(input, key_handle, opts \\ %{}),
    do: Ed25519Signer.action_approval(input, key_handle, opts)

  @typedoc """
  Exact fields for `sign_offline_grant/3`: the contract-major-2 grant fields of
  `t:BoundedAuthorityReportAdapter.V2.grant_input/0` plus `:limits`, the count, value,
  currency, window and freshness limits for offline use. No other key is accepted.
  """
  @type offline_grant_input :: %{
          issuer: binary(),
          grant_id: binary(),
          audiences: [binary()],
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          holder_thumbprint: binary(),
          operations: [BoundedAuthorityProtocol.V2.Operation.t()],
          limits: BoundedAuthorityProtocol.OfflineGrant.Limits.t()
        }

  @doc """
  Signs an offline grant: a contract-major-2 grant that also states how the holder may use
  it while the accepting service cannot reach the issuer.

  Returns `{:ok, %{grant: grant_compact}}`. A verifier checks it with
  `BoundedAuthorityProtocol.OfflineGrant.verify_grant/3`. Ordinary contract-major-2
  verifiers refuse it. The holder signs requests under it with
  `BoundedAuthorityReportAdapter.V2.sign_report/3`.

  The host that accepts the grant enforces the limits. It keeps the durable count of uses,
  compares its own clock and checks the age of its withdrawal evidence. See the protocol's
  offline grant guide.

  ## Parameters

    * `input`: a map with exactly the fields of `t:offline_grant_input/0`.
    * `key_handle`: the issuer's handle. Its key version must allow `:offline_grant`.
    * `opts`: `:bounds` and `:role_attestation`, as for `sign_grant/3`.

  ## Errors

    * `:invalid_grant`: a field is missing, unexpected or of the wrong type, or `opts` is
      invalid. The key handle is not called.
    * `:invalid_key_handle`, `:invalid_role_attestation` and `:signing_failed`: as for
      `sign_grant/3`.
    * `{:producer_error, :invalid}`: the protocol package refused a value, for example a
      `:window_end` after the grant expires.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.{OfflineGrant, V2}

  input = %{
    issuer: "https://issuer.example",
    grant_id: "urn:example:grant:field-parts",
    audiences: ["https://parts.example"],
    issued_at: now,
    not_before: now,
    expires_at: now + 86_400,
    holder_thumbprint: holder_thumbprint,
    operations: [%V2.Operation{name: "order_part", selectors: [:all]}],
    limits: %OfflineGrant.Limits{
      count: 3,
      value: 5_000,
      currency: "USD",
      window_end: now + 28_800,
      freshness: 3_600
    }
  }

  {:ok, %{grant: offline_grant}} = BoundedAuthorityReportAdapter.sign_offline_grant(input, issuer)
  {:ok, decoded} = OfflineGrant.decode_grant(offline_grant, %{})
  decoded.limits.count
  #=> 3
  ```
  """
  @doc since: "2.1.0"
  @spec sign_offline_grant(offline_grant_input(), key_handle(), grant_opts() | keyword()) ::
          {:ok, grant_compact()} | {:error, grant_sign_error()}
  def sign_offline_grant(input, key_handle, opts \\ %{}),
    do: ProfileSigner.offline_grant(input, key_handle, opts)

  @typedoc """
  Exact fields for `sign_delegated_grant/3`: the contract-major-2 grant fields of
  `t:BoundedAuthorityReportAdapter.V2.grant_input/0`, plus

  * `:parent_compact`, the exact grant that this link narrows;
  * `:depth`, how many more links may follow this one;
  * `:offline`, narrower offline limits, or `nil` when the next holder acts only online.
  """
  @type delegated_grant_input :: %{
          parent_compact: binary(),
          issuer: binary(),
          grant_id: binary(),
          audiences: [binary()],
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          holder_thumbprint: binary(),
          operations: [BoundedAuthorityProtocol.V2.Operation.t()],
          depth: integer(),
          offline: BoundedAuthorityProtocol.OfflineGrant.Limits.t() | nil
        }

  @typedoc """
  Options that accept only `:bounds`, with the semantics in `t:opts/0`. Also accepted as a
  keyword list.
  """
  @type bounds_opts :: %{
          optional(:bounds) => BoundedAuthorityProtocol.V1.Bounds.t() | map()
        }

  @doc """
  Signs a delegated grant: a holder passes a smaller share of its own grant to another
  holder.

  Returns `{:ok, %{grant: grant_compact}}`. The holder of the parent grant signs, so
  `key_handle` is the parent holder's handle and `:holder_thumbprint` names the next
  holder. A receiver checks the whole chain with
  `BoundedAuthorityProtocol.Delegation.check_chain/2`, or a request under it with
  `BoundedAuthorityProtocol.Delegation.check_envelope/4`. The next holder signs requests
  with `BoundedAuthorityReportAdapter.V2.sign_report/3`.

  This function signs one link. It does not check that the link stays inside its parent.
  The receiver's chain check refuses a link that is wider than its parent, signed by
  another key or withdrawn by the issuer.

  ## Parameters

    * `input`: a map with exactly the fields of `t:delegated_grant_input/0`.
    * `key_handle`: the parent holder's handle. Its key version must allow
      `:delegated_grant`.
    * `opts`: `:bounds` only.

  ## Errors

    * `:invalid_grant`: a field is missing, unexpected or of the wrong type, or `opts` is
      invalid. The key handle is not called.
    * `:invalid_key_handle` and `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused a value, for example a
      `:depth` outside its limits.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.{Delegation, V2}
  alias BoundedAuthorityReportAdapter.V2, as: SignerV2

  {:ok, {_, worker_public, _, _}} = MyApp.DevKey.key_snapshot({:holder, "worker-key-1"})
  {:ok, worker_thumbprint} = BoundedAuthorityReportAdapter.public_key_thumbprint(worker_public)

  root = %{
    issuer: "https://issuer.example",
    grant_id: "urn:example:grant:records",
    audiences: ["https://records.example"],
    issued_at: now,
    not_before: now,
    expires_at: now + 3600,
    holder_thumbprint: holder_thumbprint,
    operations: [%V2.Operation{name: "read_record", selectors: [:all]}]
  }

  {:ok, %{grant: root_grant}} = SignerV2.sign_grant(root, issuer)

  link =
    Map.merge(root, %{
      parent_compact: root_grant,
      grant_id: "urn:example:grant:records-worker",
      expires_at: now + 600,
      holder_thumbprint: worker_thumbprint,
      depth: 0,
      offline: nil
    })

  {:ok, %{grant: worker_grant}} = BoundedAuthorityReportAdapter.sign_delegated_grant(link, holder)
  {:ok, decoded} = Delegation.decode_grant(worker_grant, %{})
  decoded.depth
  #=> 0
  ```
  """
  @doc since: "2.1.0"
  @spec sign_delegated_grant(delegated_grant_input(), key_handle(), bounds_opts() | keyword()) ::
          {:ok, grant_compact()} | {:error, grant_sign_error()}
  def sign_delegated_grant(input, key_handle, opts \\ %{}),
    do: ProfileSigner.delegated_grant(input, key_handle, opts)

  @typedoc """
  Exact fields for `sign_budget_assertion/3`.

  * `:jti` identifies the assertion, `:iss` the issuer and `:aud` the service that checks it.
  * `:grant_digest` is the raw SHA-256 digest of the exact grant compact.
  * `:cap` and `:spent` are totals in the smallest unit of `:currency`.
  * `:seq` rises with every assertion for the grant.
  * `:window_start`, `:window_end` and `:iat` are integer Unix seconds.
  """
  @type budget_assertion_input :: %{
          jti: binary(),
          iss: binary(),
          aud: binary(),
          grant_digest: binary(),
          currency: binary(),
          cap: integer(),
          spent: integer(),
          seq: integer(),
          window_start: integer(),
          window_end: integer(),
          iat: integer()
        }

  @typedoc "Signed budget result. `:budget_assertion` is the compact JWS string."
  @type budget_assertion_compact :: %{budget_assertion: binary()}

  @typedoc """
  Closed budget-assertion error union. `:invalid_budget_assertion` means malformed fields
  or options. The other members have the meanings in `t:grant_sign_error/0`.
  """
  @type budget_assertion_sign_error ::
          :invalid_budget_assertion
          | :invalid_key_handle
          | :invalid_role_attestation
          | :signing_failed
          | {:producer_error, :invalid}

  @doc """
  Signs a budget assertion: the issuer's statement of the ceiling and the total spent so
  far under one exact grant.

  Returns `{:ok, %{budget_assertion: compact}}`. A verifier checks it with
  `BoundedAuthorityProtocol.BudgetAssertion.verify/3`. Use `sign_budget_window/3` when the
  totals must stay private to the issuer.

  The issuer keeps the ledger. It is responsible for correct totals and for raising `:seq`
  with every assertion. This function reads no ledger and reserves nothing.

  ## Parameters

    * `input`: a map with exactly the fields of `t:budget_assertion_input/0`.
    * `key_handle`: the issuer's handle. Its key version must allow `:budget_assertion`.
    * `opts`: `:bounds` and `:role_attestation`, as for `sign_grant/3`.

  ## Errors

    * `:invalid_budget_assertion`: a field is missing, unexpected or of the wrong type, or
      `opts` is invalid. The key handle is not called.
    * `:invalid_key_handle`, `:invalid_role_attestation` and `:signing_failed`: as for
      `sign_grant/3`.
    * `{:producer_error, :invalid}`: the protocol package refused a value, for example
      `:spent` above `:cap`.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.BudgetAssertion

  input = %{
    jti: "urn:example:budget:7",
    iss: "https://issuer.example",
    aud: "https://records.example",
    grant_digest: :crypto.hash(:sha256, grant),
    currency: "USD",
    cap: 50_000,
    spent: 42_000,
    seq: 7,
    window_start: now,
    window_end: now + 3600,
    iat: now
  }

  {:ok, %{budget_assertion: compact}} =
    BoundedAuthorityReportAdapter.sign_budget_assertion(input, issuer)

  {:ok, decoded} = BudgetAssertion.decode(compact, %{})
  decoded.cap - decoded.spent
  #=> 8000
  ```
  """
  @doc since: "2.1.0"
  @spec sign_budget_assertion(budget_assertion_input(), key_handle(), grant_opts() | keyword()) ::
          {:ok, budget_assertion_compact()} | {:error, budget_assertion_sign_error()}
  def sign_budget_assertion(input, key_handle, opts \\ %{}),
    do: ProfileSigner.budget_assertion(input, key_handle, opts)

  @typedoc """
  Fields for `sign_budget_window/3`.

  * `:jti` identifies the attestation, `:iss` the issuer and `:aud` the one service that
    draws from the allotment.
  * `:budget` names the budget. `:unit` is a currency code or any unit you count.
  * `:grant_digest` is the raw SHA-256 digest of the exact grant compact, from
    `BoundedAuthorityProtocol.BudgetWindow.V1.grant_digest/2`.
  * `:allot` is the amount for this window and `:seq` its position, starting at 1.
  * `:window_start`, `:window_end`, `:iat`, `:nbf` and `:exp` are integer Unix seconds with
    `window_start <= nbf < exp <= window_end` and `iat <= nbf`.
  """
  @type budget_window_input :: %{
          jti: binary(),
          iss: binary(),
          aud: binary(),
          budget: binary(),
          unit: binary(),
          grant_digest: binary(),
          allot: integer(),
          seq: integer(),
          window_start: integer(),
          window_end: integer(),
          iat: integer(),
          nbf: integer(),
          exp: integer()
        }

  @typedoc "Signed allotment result. `:budget_window` is the compact JWS string."
  @type budget_window_compact :: %{budget_window: binary()}

  @typedoc """
  Closed budget-window error union. `:invalid_budget_window` means malformed fields or
  options. The other members have the meanings in `t:grant_sign_error/0`.
  """
  @type budget_window_sign_error ::
          :invalid_budget_window
          | :invalid_key_handle
          | :invalid_role_attestation
          | :signing_failed
          | {:producer_error, :invalid}

  @doc """
  Signs a budget window: the issuer allots an amount to one service, for one time window,
  under one exact grant (`bap-budget-window/1`).

  Returns `{:ok, %{budget_window: compact}}`. The service checks it with
  `BoundedAuthorityProtocol.BudgetWindow.V1.verify_attestation/2`, then compares its own
  total with `BoundedAuthorityProtocol.BudgetWindow.V1.allotment_headroom/2`. The issuer's
  ceiling and total spent are not in the signed statement.

  A budget window only narrows what the grant allows. The service keeps the durable total
  that it has drawn, and the highest `:seq` that it has accepted.

  ## Parameters

    * `input`: a map with the fields of `t:budget_window_input/0`.
    * `key_handle`: the issuer's handle. Its key version must allow `:budget_window`.
    * `opts`: `:bounds` and `:role_attestation`, as for `sign_grant/3`.

  ## Errors

    * `:invalid_budget_window`: a field is missing or of the wrong type, or `opts` is
      invalid.
    * `:invalid_key_handle`, `:invalid_role_attestation` and `:signing_failed`: as for
      `sign_grant/3`.
    * `{:producer_error, :invalid}`: the protocol package refused a value, for example a
      negative `:allot`, a `:seq` of 0 or a validity interval outside the window.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.BudgetWindow.V1, as: BudgetWindow

  {:ok, grant_digest} = BudgetWindow.grant_digest(grant, %{})

  {:ok, %{budget_window: compact}} =
    BoundedAuthorityReportAdapter.sign_budget_window(
      %{
        jti: "urn:example:budget-window:archive-1",
        iss: "https://issuer.example",
        aud: "https://records.example",
        budget: "urn:example:budget:archive-storage",
        unit: "megabyte",
        grant_digest: grant_digest,
        allot: 2_500,
        seq: 1,
        window_start: now,
        window_end: now + 86_400,
        iat: now,
        nbf: now,
        exp: now + 3600
      },
      issuer
    )

  {:ok, {_, issuer_public_key, _, _}} = MyApp.DevKey.key_snapshot({:issuer, "issuer-key-1"})

  {:ok, facts} =
    BudgetWindow.verify_attestation(compact, %BudgetWindow.ExpectedBudgetWindow{
      attestor: %V1.HistoricalPublicKey{
        key_id: "issuer-key-1",
        public_key: issuer_public_key,
        valid_from: now - 60,
        valid_before: now + 86_400
      },
      issuer: "https://issuer.example",
      audience: "https://records.example",
      budget: "urn:example:budget:archive-storage",
      unit: "megabyte",
      grant_digest: grant_digest,
      min_seq: 0,
      max_age: 300,
      now: now + 1,
      bounds: %{}
    })

  # 2,500 allotted, 1,900 drawn in this window with the new request included.
  BudgetWindow.allotment_headroom(facts, 1_900)
  #=> {:ok, 600}
  ```
  """
  @doc since: "2.1.0"
  @spec sign_budget_window(budget_window_input(), key_handle(), grant_opts() | keyword()) ::
          {:ok, budget_window_compact()} | {:error, budget_window_sign_error()}
  def sign_budget_window(input, key_handle, opts \\ %{}),
    do: ProfileSigner.budget_window(input, key_handle, opts)

  @typedoc """
  Fields for `sign_signed_response/3`.

  * `:iss` identifies the responder and `:aud` the one requester.
  * `:iat` is integer Unix seconds and `:status` the final HTTP status, 200 through 599.
  * `:request_digest` and `:context_digest` are raw 32-byte digests that your host defines.
    Neither can be all zeros.
  * `:content` is the exact response content, before any content coding. It can be empty.
  * `:provenance` is a list of up to eight distinct labels, returned in order to the
    verifier.
  """
  @type signed_response_input :: %{
          iss: binary(),
          aud: binary(),
          iat: integer(),
          status: integer(),
          request_digest: binary(),
          content: binary(),
          context_digest: binary(),
          provenance: [binary()]
        }

  @typedoc "Signed response result. `:signed_response` is the compact JWS string."
  @type signed_response_compact :: %{signed_response: binary()}

  @typedoc """
  Closed signed-response error union. `:invalid_signed_response` means malformed fields or
  options. The other members have the meanings in `t:sign_error/0`.
  """
  @type signed_response_sign_error ::
          :invalid_signed_response
          | :invalid_key_handle
          | :signing_failed
          | {:producer_error, :invalid}

  @doc """
  Signs an HTTP response: the responder states that this status and this content answer one
  authenticated request (`bap-signed-response/http/1`).

  Returns `{:ok, %{signed_response: compact}}`. The requester checks it with
  `BoundedAuthorityProtocol.SignedResponse.V1.verify_response/2` and the content bytes that
  it received. A signed response grants nothing and does not prove that it is recent.

  Pass the content itself. The protocol package computes its digest, so the signed digest
  always matches bytes that the signer held. Your host defines the request and context
  digests. The request digest must identify one request that the host authenticated and
  never reuses. Sign at most one final response for each request digest.

  ## Parameters

    * `input`: a map with the fields of `t:signed_response_input/0`.
    * `key_handle`: the responder's handle. Its key version must allow `:signed_response`.
    * `opts`: `:bounds` only. Its `response_body_bytes` value limits the content.

  ## Errors

    * `:invalid_signed_response`: a field is missing or of the wrong type, or `opts` is
      invalid.
    * `:invalid_key_handle` and `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused a value, for example a
      status outside 200 through 599, a repeated provenance label or content above the
      limit.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.SignedResponse.V1, as: SignedResponse

  responder = {MyApp.DevKey, {:host, "records-responder-1"}}
  body = ~s({"archived":"minutes-2026-10-01.pdf"})
  request_digest = :crypto.hash(:sha256, "the request that the host authenticated")
  context_digest = :crypto.hash(:sha256, "application/json records.example/archive")

  {:ok, %{signed_response: compact}} =
    BoundedAuthorityReportAdapter.sign_signed_response(
      %{
        iss: "https://records.example",
        aud: "urn:example:requester:archive-agent",
        iat: now,
        status: 200,
        request_digest: request_digest,
        content: body,
        context_digest: context_digest,
        provenance: ["records.example/archive"]
      },
      responder
    )

  {:ok, {_, responder_public_key, _, _}} =
    MyApp.DevKey.key_snapshot({:host, "records-responder-1"})

  expected = %SignedResponse.ExpectedSignedResponse{
    responder: %V1.HistoricalPublicKey{
      key_id: "records-responder-1",
      public_key: responder_public_key,
      valid_from: now - 60,
      valid_before: now + 3600
    },
    issuer: "https://records.example",
    audience: "urn:example:requester:archive-agent",
    request_digest: request_digest,
    status: 200,
    content: body,
    context_digest: context_digest,
    bounds: %{}
  }

  {:ok, _facts} = SignedResponse.verify_response(compact, expected)
  SignedResponse.verify_response(compact, %{expected | content: "changed"})
  #=> {:error, :invalid}
  ```
  """
  @doc since: "2.1.0"
  @spec sign_signed_response(signed_response_input(), key_handle(), bounds_opts() | keyword()) ::
          {:ok, signed_response_compact()} | {:error, signed_response_sign_error()}
  def sign_signed_response(input, key_handle, opts \\ %{}),
    do: ProfileSigner.signed_response(input, key_handle, opts)

  @typedoc """
  Fields for `sign_detached_artifact/3`.

  * `:grant_compact` is a contract-major-2 grant or an offline grant.
  * `:invocation_id` and `:operation` are as in `t:report/0`.
  * `:cast_arguments` is the tagged argument tree that your host reads from the artifact.
  * `:artifact_digest` is the raw 32-byte digest of the exact artifact bytes, from
    `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.artifact_digest/2` or its
    streaming functions.
  * `:artifact_format` names the format, as agreed with the receiver.
  * `:nonce` is optional. Leave it out or pass `nil` when the receiver requires none.
  """
  @type detached_artifact_input :: %{
          optional(:nonce) => binary() | nil,
          grant_compact: binary(),
          invocation_id: binary(),
          operation: binary(),
          cast_arguments: Json.value(),
          artifact_digest: binary(),
          artifact_format: binary()
        }

  @doc """
  Signs a holder proof over a file or message instead of an HTTP request.

  Returns `{:ok, %{grant: grant_compact, proof: proof_compact}}` with the grant unchanged.
  The receiver checks the pair and the digest of the bytes that it received with
  `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.check_envelope/2`.

  Compute the digest and read the arguments before you call this function. It reads no
  file. It also does not compare the grant's holder, window, operation or selectors with
  the artifact. The receiver's check does.

  A delegated grant is refused on this path.

  ## Parameters

    * `input`: a map with the fields of `t:detached_artifact_input/0`.
    * `key_handle`: the holder's handle. Its key version must allow `:artifact_proof`.
    * `opts`: `:bounds`, `:issued_at` and `:proof_id`, as for `sign_report/3`.

  ## Errors

    * `:invalid_report`: a field is missing or of the wrong type, the grant is not a
      contract-major-2 or offline grant, or `opts` is invalid. The key handle is not
      called.
    * `:invalid_key_handle` and `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused a value, for example a
      digest that is not 32 bytes.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityReportAdapter.V2, as: SignerV2

  {:ok, %{grant: measurement_grant}} =
    SignerV2.sign_grant(
      %{
        issuer: "https://issuer.example",
        grant_id: "urn:example:grant:measurements",
        audiences: ["https://records.example"],
        issued_at: now,
        not_before: now,
        expires_at: now + 3600,
        holder_thumbprint: holder_thumbprint,
        operations: [
          %V2.Operation{
            name: "record_measurement",
            selectors: [{:lte, ["celsius"], {:integer, 25}}]
          }
        ]
      },
      issuer
    )

  artifact = ~s({"celsius":21})
  {:ok, arguments} = V1.Json.decode(artifact)
  {:ok, digest} = DetachedArtifact.artifact_digest(artifact, %{})

  {:ok, envelope} =
    BoundedAuthorityReportAdapter.sign_detached_artifact(
      %{
        grant_compact: measurement_grant,
        invocation_id: "6d7e8f90-ab1c-4d2e-8f3a-4b5c6d7e8f90",
        operation: "record_measurement",
        cast_arguments: arguments,
        artifact_digest: digest,
        artifact_format: "urn:example:measurement-json:v1"
      },
      holder,
      issued_at: now
    )

  envelope.grant == measurement_grant
  #=> true
  ```
  """
  @doc since: "2.1.0"
  @spec sign_detached_artifact(detached_artifact_input(), key_handle(), opts() | keyword()) ::
          {:ok, envelope()} | {:error, sign_error()}
  def sign_detached_artifact(input, key_handle, opts \\ %{}),
    do: ProfileSigner.detached_artifact(input, key_handle, opts)

  @typedoc """
  Exact fields for `sign_query_projection/3`. `:query` is the effective query after your
  query engine has applied its types and defaults. `:grant_compact` is a contract-major-2
  grant. The other fields are as in `t:detached_artifact_input/0`.
  """
  @type query_projection_input :: %{
          optional(:nonce) => binary() | nil,
          grant_compact: binary(),
          invocation_id: binary(),
          operation: binary(),
          query: BoundedAuthorityProtocol.QueryProjection.NormalizedQuery.t()
        }

  @typedoc """
  Signed query result: the unchanged `:grant`, the holder's `:proof` and the exact
  `:artifact` bytes to send with them.
  """
  @type query_projection_envelope :: %{grant: binary(), proof: binary(), artifact: binary()}

  @doc """
  Signs the effective client query and returns the exact bytes that the proof covers.

  Returns `{:ok, %{grant: grant_compact, proof: proof_compact, artifact: bytes}}`. Send all
  three. The receiver decodes the artifact with
  `BoundedAuthorityProtocol.QueryProjection.decode/2`, checks the proof with
  `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.check_envelope/2`, projects
  its own query again and requires equal bytes before it runs the query.

  The artifact format is always `io.bounded-authority/query-projection`. The query is
  projected and encoded before the key handle is called. As with
  `sign_detached_artifact/3`, the receiver compares the grant with the query.

  ## Parameters

    * `input`: a map with exactly the fields of `t:query_projection_input/0`.
    * `key_handle`: the holder's handle. Its key version must allow `:artifact_proof`.
    * `opts`: `:bounds`, `:issued_at` and `:proof_id`, as for `sign_report/3`.

  ## Errors

    * `:invalid_report`: a field is missing, unexpected or of the wrong type, the grant is
      not a contract-major-2 grant, or `opts` is invalid.
    * `:invalid_key_handle` and `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package cannot express the query or
      refused another value. The key handle is not called for a refused query.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.{QueryProjection, V2}
  alias BoundedAuthorityReportAdapter.V2, as: SignerV2

  {:ok, %{grant: query_grant}} =
    SignerV2.sign_grant(
      %{
        issuer: "https://issuer.example",
        grant_id: "urn:example:grant:search",
        audiences: ["https://records.example"],
        issued_at: now,
        not_before: now,
        expires_at: now + 3600,
        holder_thumbprint: holder_thumbprint,
        operations: [
          %V2.Operation{name: "query", selectors: [{:equals, ["resource"], {:string, "records"}}]}
        ]
      },
      issuer
    )

  query = %QueryProjection.NormalizedQuery{
    resource: "records",
    field: "search",
    arguments: {:object, []},
    filter: {:array, [{:string, "true"}]},
    selections: {:array, [{:array, [{:string, "id"}]}]},
    sort: {:array, []},
    page: {:object, []}
  }

  {:ok, envelope} =
    BoundedAuthorityReportAdapter.sign_query_projection(
      %{
        grant_compact: query_grant,
        invocation_id: "7e8f90ab-1c2d-4e3f-9a4b-5c6d7e8f90ab",
        operation: "query",
        query: query
      },
      holder,
      issued_at: now
    )

  {:ok, projected} = QueryProjection.project(query, %{})
  QueryProjection.decode(envelope.artifact, %{}) == {:ok, projected}
  #=> true
  ```
  """
  @doc since: "2.1.0"
  @spec sign_query_projection(query_projection_input(), key_handle(), opts() | keyword()) ::
          {:ok, query_projection_envelope()} | {:error, sign_error()}
  def sign_query_projection(input, key_handle, opts \\ %{}),
    do: ProfileSigner.query_projection(input, key_handle, opts)

  @typedoc """
  The exact pending permission request: the operation, its tagged arguments and the session
  that asked.
  """
  @type permission_request :: %{
          operation: binary(),
          cast_arguments: Json.value(),
          session_id: binary()
        }

  @typedoc """
  Exact fields for `sign_permission_answer/3`. `:proof_id` belongs to the input here, not to
  the options. `:selected_option` is the identifier of the chosen option. `:nonce` is
  optional.
  """
  @type permission_answer_input :: %{
          optional(:nonce) => binary() | nil,
          grant_compact: binary(),
          proof_id: binary(),
          invocation_id: binary(),
          request: permission_request(),
          selected_option: binary()
        }

  @typedoc """
  Options that accept `:bounds` and `:issued_at`, with the semantics in `t:opts/0`. Also
  accepted as a keyword list.
  """
  @type timed_opts :: %{
          optional(:bounds) => BoundedAuthorityProtocol.V1.Bounds.t() | map(),
          optional(:issued_at) => integer()
        }

  @typedoc "Signed answer: the unchanged `:grant` and `:selected_option`, and the new `:proof`."
  @type permission_answer_envelope :: %{
          grant: binary(),
          proof: binary(),
          selected_option: binary()
        }

  @doc """
  Signs a holder's answer to an Agent Client Protocol (ACP) permission request.

  Returns `{:ok, %{grant: grant_compact, proof: proof_compact, selected_option: option}}`.
  The agent host checks it against the request that it saved, with
  `BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer.check_envelope/2`.

  The grant must name the operation `ba.acp.permission.approve`. The proof covers the
  pending operation, its arguments, the session and the selected option. The
  [ACP signing guide](sign-agent-client-protocol.html) shows the full flow.

  ## Parameters

    * `input`: a map with exactly the fields of `t:permission_answer_input/0`.
    * `key_handle`: the holder's handle. Its key version must allow
      `:permission_answer_proof`.
    * `opts`: `:bounds` and `:issued_at`.

  ## Errors

    * `:invalid_report`: a field is missing, unexpected or of the wrong type, the grant is
      not a contract-major-2 grant, or `opts` is invalid. The key handle is not called.
    * `:invalid_key_handle` and `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused a value, for example a
      session identifier with a control character.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityReportAdapter.V2, as: SignerV2

  {:ok, %{grant: answer_grant}} =
    SignerV2.sign_grant(
      %{
        issuer: "https://issuer.example",
        grant_id: "urn:example:grant:permission-answers",
        audiences: ["https://agent.example"],
        issued_at: now,
        not_before: now,
        expires_at: now + 600,
        holder_thumbprint: holder_thumbprint,
        operations: [%V2.Operation{name: "ba.acp.permission.approve", selectors: [:all]}]
      },
      issuer
    )

  {:ok, answer} =
    BoundedAuthorityReportAdapter.sign_permission_answer(
      %{
        grant_compact: answer_grant,
        proof_id: "urn:example:proof:permission-1",
        invocation_id: "8f90ab1c-2d3e-4f4a-8b5c-6d7e8f90ab1c",
        request: %{
          operation: "write_file",
          cast_arguments: {:object, [{"path", {:string, "/work/notes.txt"}}]},
          session_id: "session:example"
        },
        selected_option: "allow-once"
      },
      holder,
      issued_at: now
    )

  answer.selected_option
  #=> "allow-once"
  ```
  """
  @doc since: "2.1.0"
  @spec sign_permission_answer(permission_answer_input(), key_handle(), timed_opts() | keyword()) ::
          {:ok, permission_answer_envelope()} | {:error, sign_error()}
  def sign_permission_answer(input, key_handle, opts \\ %{}),
    do: ProfileSigner.permission_answer(input, key_handle, opts)

  @typedoc """
  Exact fields for `sign_session_proof/3`.

  * `:target_uri` is the HTTPS endpoint of the agent host.
  * `:working_directory`, `:roots` and `:tool_servers` are the settings that the session
    will start with, in the form of `BoundedAuthorityProtocol.SessionBounds.SessionContext`.
  * `:bounds_digest` is the raw 32-byte digest of the policy, from
    `BoundedAuthorityProtocol.SessionBounds.bounds_digest/2`.
  * `:statement_digest` is the raw SHA-256 digest of the exact signed bounds statement.
  * `:nonce` is the statement's nonce. It is required and not empty.
  """
  @type session_proof_input :: %{
          grant_compact: binary(),
          invocation_id: binary(),
          target_uri: binary(),
          working_directory: binary(),
          roots: [map()],
          tool_servers: [map()],
          bounds_digest: binary(),
          statement_digest: binary(),
          nonce: binary()
        }

  @doc """
  Signs the proof that starts an Agent Client Protocol (ACP) session inside limits that an
  issuer signed.

  Returns `{:ok, %{grant: grant_compact, proof: proof_compact}}`. The agent host checks it
  with `BoundedAuthorityProtocol.SessionBounds.check_session_proof/2`, which also checks
  the bounds statement, both digests and that the session stays inside the limits. Do not
  replace that check with `BoundedAuthorityProtocol.V2.check_envelope/2`.

  The protocol fixes the method `POST` and the operation `ba.acp.session.create`, which the
  grant must name. This function does not check the bounds statement or start a session.
  The [ACP signing guide](sign-agent-client-protocol.html) shows the full flow.

  ## Parameters

    * `input`: a map with exactly the fields of `t:session_proof_input/0`.
    * `key_handle`: the holder's handle. Its key version must allow `:holder_proof`.
    * `opts`: `:bounds`, `:issued_at` and `:proof_id`, as for `sign_report/3`.

  ## Errors

    * `:invalid_report`: a field is missing, unexpected or of the wrong type, the nonce is
      empty, the grant is not a contract-major-2 grant, or `opts` is invalid. The key
      handle is not called.
    * `:invalid_key_handle` and `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused a value, for example a
      relative path or an all-zero digest.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.{SessionBounds, V2}
  alias BoundedAuthorityReportAdapter.V2, as: SignerV2

  {:ok, %{grant: session_grant}} =
    SignerV2.sign_grant(
      %{
        issuer: "https://issuer.example",
        grant_id: "urn:example:grant:sessions",
        audiences: ["https://agent.example"],
        issued_at: now,
        not_before: now,
        expires_at: now + 600,
        holder_thumbprint: holder_thumbprint,
        operations: [%V2.Operation{name: "ba.acp.session.create", selectors: [:all]}]
      },
      issuer
    )

  policy = %SessionBounds.SandboxBounds{
    file_system_roots: [%{"path" => "/work", "mode" => "write"}],
    command_patterns: [],
    network_destinations: [],
    publication: nil
  }

  {:ok, bounds_digest} = SessionBounds.bounds_digest(policy, %{})
  statement = "the exact bounds statement that the issuer sent"

  {:ok, session} =
    BoundedAuthorityReportAdapter.sign_session_proof(
      %{
        grant_compact: session_grant,
        invocation_id: "90ab1c2d-3e4f-4a5b-9c6d-7e8f90ab1c2d",
        target_uri: "https://agent.example/acp",
        working_directory: "/work",
        roots: [%{"path" => "/work", "mode" => "write"}],
        tool_servers: [],
        bounds_digest: bounds_digest,
        statement_digest: :crypto.hash(:sha256, statement),
        nonce: "session-challenge-1"
      },
      holder,
      issued_at: now
    )

  session.grant == session_grant
  #=> true
  ```
  """
  @doc since: "2.1.0"
  @spec sign_session_proof(session_proof_input(), key_handle(), opts() | keyword()) ::
          {:ok, envelope()} | {:error, sign_error()}
  def sign_session_proof(input, key_handle, opts \\ %{}),
    do: ProfileSigner.session_proof(input, key_handle, opts)

  @typedoc """
  Exact fields for `sign_enforcement_acknowledgment/3`. The digests are those of
  `t:session_proof_input/0`. `:session_id` is the identifier that the host returned.
  `:mechanisms` has one entry for each part of the policy, in the form
  `%{"member" => pointer, "mechanism" => name}`.
  """
  @type enforcement_acknowledgment_input :: %{
          bounds_digest: binary(),
          statement_digest: binary(),
          invocation_id: binary(),
          session_id: binary(),
          mechanisms: [map()]
        }

  @typedoc "Signed acknowledgment. `:enforcement_acknowledgment` is the compact JWS string."
  @type enforcement_acknowledgment_compact :: %{enforcement_acknowledgment: binary()}

  @doc """
  Signs the agent host's statement of how it enforces the limits of one Agent Client
  Protocol (ACP) session.

  Returns `{:ok, %{enforcement_acknowledgment: compact}}`. The client checks it with
  `BoundedAuthorityProtocol.SessionBounds.check_enforcement_acknowledgment/2` before it
  sends work.

  Apply the limits first, then sign. The signature proves only that the host made the
  statement. Neither this library nor the verifier inspects the sandbox. The
  [ACP signing guide](sign-agent-client-protocol.html) shows the full flow.

  ## Parameters

    * `input`: a map with exactly the fields of `t:enforcement_acknowledgment_input/0`.
    * `key_handle`: the agent host's handle. Its key version must allow
      `:enforcement_acknowledgment`.
    * `opts`: `:bounds` and `:issued_at`.

  ## Errors

    * `:invalid_report`: a field is missing, unexpected or of the wrong type, or `opts` is
      invalid. The key handle is not called.
    * `:invalid_key_handle` and `:signing_failed`: as for `sign_report/3`.
    * `{:producer_error, :invalid}`: the protocol package refused a value, for example an
      unknown mechanism name.

  ## Example

  ```elixir
  agent_host = {MyApp.DevKey, {:host, "agent-host-key-1"}}

  input = %{
    bounds_digest: :crypto.hash(:sha256, "the policy"),
    statement_digest: :crypto.hash(:sha256, "the exact bounds statement"),
    invocation_id: "90ab1c2d-3e4f-4a5b-9c6d-7e8f90ab1c2d",
    session_id: "session:example",
    mechanisms: [
      %{"member" => "/file_system_roots", "mechanism" => "filesystem-mediation"},
      %{"member" => "/file_system_roots/0", "mechanism" => "filesystem-mediation"},
      %{"member" => "/command_patterns", "mechanism" => "deny-all"},
      %{"member" => "/network_destinations", "mechanism" => "deny-all"},
      %{"member" => "/publication", "mechanism" => "deny-all"}
    ]
  }

  {:ok, %{enforcement_acknowledgment: _compact}} =
    BoundedAuthorityReportAdapter.sign_enforcement_acknowledgment(input, agent_host,
      issued_at: now
    )

  BoundedAuthorityReportAdapter.sign_enforcement_acknowledgment(input, holder)
  #=> {:error, :invalid_key_handle}
  ```
  """
  @doc since: "2.1.0"
  @spec sign_enforcement_acknowledgment(
          enforcement_acknowledgment_input(),
          key_handle(),
          timed_opts() | keyword()
        ) ::
          {:ok, enforcement_acknowledgment_compact()} | {:error, sign_error()}
  def sign_enforcement_acknowledgment(input, key_handle, opts \\ %{}),
    do: ProfileSigner.enforcement_acknowledgment(input, key_handle, opts)

  @typedoc """
  The one field for `sign_terminal_receipt/3`: `:content_digest`, the envelope digest as
  `"sha-256:"` followed by 43 base64url characters. An all-zero digest is refused.
  """
  @type terminal_receipt_input :: %{content_digest: binary()}

  @typedoc """
  Options for `sign_terminal_receipt/3`. Optional `:issued_at` is integer Unix seconds from
  0 through 253402300799 and defaults to the system time. Also accepted as a keyword list.
  """
  @type terminal_receipt_opts :: %{optional(:issued_at) => integer()}

  @typedoc """
  Signed receipt entry. `:signature` is a tagged JSON object to place in the `signatures`
  list of the federation envelope.
  """
  @type terminal_receipt_signature :: %{signature: Json.value()}

  @typedoc """
  Closed terminal-receipt error union. `:invalid_terminal_receipt` means a malformed digest
  or option. `:invalid_key_handle` also covers a key identifier that contains a period.
  `:signing_failed` has the meaning in `t:sign_error/0`.
  """
  @type terminal_receipt_sign_error ::
          :invalid_terminal_receipt | :invalid_key_handle | :signing_failed

  @doc """
  Signs the entry that closes a delegated task in an Agent Blueprint Protocol federation
  envelope.

  Returns `{:ok, %{signature: entry}}`. Your host builds the envelope, computes its digest,
  adds the entry and checks the result with the
  [`agent_blueprint_protocol`](https://hex.pm/packages/agent_blueprint_protocol) package.
  The entry is an Ed25519 signature over unencoded canonical JSON (RFC 7797), not a compact
  JWS, so the protocol package has no verifier for it.

  The host owns the task's state. Sign one final outcome for each task.

  ## Parameters

    * `input`: a map with exactly `:content_digest`.
    * `key_handle`: the host's handle. Its key version must allow `:federation_envelope`.
    * `opts`: `:issued_at` only.

  ## Errors

    * `:invalid_terminal_receipt`: the digest or `opts` is invalid. The key handle is not
      called.
    * `:invalid_key_handle`: as for `sign_report/3`, or the key identifier contains a
      period or is not valid UTF-8.
    * `:signing_failed`: as for `sign_report/3`.

  ## Example

  ```elixir
  task_host = {MyApp.DevKey, {:host, "task-host-key-1"}}
  digest = :crypto.hash(:sha256, "the canonical envelope without signatures")

  {:ok, %{signature: {:object, entry}}} =
    BoundedAuthorityReportAdapter.sign_terminal_receipt(
      %{content_digest: "sha-256:" <> Base.url_encode64(digest, padding: false)},
      task_host,
      issued_at: now
    )

  Enum.map(entry, &elem(&1, 0))
  #=> ["protected", "signed_attributes", "signature"]
  ```
  """
  @doc since: "2.1.0"
  @spec sign_terminal_receipt(
          terminal_receipt_input(),
          key_handle(),
          terminal_receipt_opts() | keyword()
        ) ::
          {:ok, terminal_receipt_signature()} | {:error, terminal_receipt_sign_error()}
  def sign_terminal_receipt(input, key_handle, opts \\ %{}),
    do: ProfileSigner.terminal_receipt(input, key_handle, opts)

  @doc """
  Returns the raw RFC 7638 thumbprint of a public key: the 32-byte SHA-256 digest that a
  grant's `holder_thumbprint` carries.

  Accepts a raw 32-byte Ed25519 public key (contract-major 1) or a 65-byte uncompressed
  SEC1 P-256 point, `0x04 || x || y` (contract-major 3). The digest is computed by the
  protocol package's JWK functions (`BoundedAuthorityProtocol.V1.Jwk` for Ed25519,
  `BoundedAuthorityProtocol.V3.EcJwk` for P-256), so the preimage is exactly the
  protocol's. Any other value, including an Ed25519 key the protocol's strict rule refuses
  and a point off the curve, returns `{:error, :invalid}`.

  ## Example

  ```elixir
  {:ok, {_, holder_public_key, _, _}} = MyApp.DevKey.key_snapshot({:holder, "holder-key-1"})
  {:ok, thumbprint} = BoundedAuthorityReportAdapter.public_key_thumbprint(holder_public_key)
  byte_size(thumbprint)
  #=> 32
  ```

  ```elixir
  BoundedAuthorityReportAdapter.public_key_thumbprint(<<0::256>>)
  #=> {:error, :invalid}
  ```
  """
  @doc since: "1.0.0"
  @spec public_key_thumbprint(binary()) :: {:ok, <<_::256>>} | {:error, :invalid}
  def public_key_thumbprint(<<_::binary-size(32)>> = public_key),
    do: raw_thumbprint(BoundedAuthorityProtocol.V1.Jwk, public_key)

  def public_key_thumbprint(<<4, _::binary-size(64)>> = public_key),
    do: raw_thumbprint(BoundedAuthorityProtocol.V3.EcJwk, public_key)

  def public_key_thumbprint(_public_key), do: {:error, :invalid}

  defp raw_thumbprint(jwk_module, public_key) do
    with {:ok, jwk} <- jwk_module.encode_public(public_key, %{}),
         {:ok, encoded} <- jwk_module.thumbprint(jwk, %{}),
         {:ok, <<_::binary-size(32)>> = thumbprint} <- Base.url_decode64(encoded, padding: false) do
      {:ok, thumbprint}
    else
      _invalid -> {:error, :invalid}
    end
  end

  @doc """
  Signs the exact message using the immutable version identified by the reference.

  Before using the key, the custodian must confirm the version allows the purpose and
  `BoundedAuthorityReportAdapter.Custody.purpose(message)` returns that same purpose.
  Return a raw 64-byte Ed25519 signature or ES256 signature in `r || s` form.
  """
  @callback sign(purpose :: Custody.purpose(), message :: binary(), reference :: term()) ::
              {:ok, binary()} | {:error, term()}

  @doc """
  Reads a key id, public key, allowed purposes and immutable reference from one version.

  The key id is nonempty. The public key is a raw 32-byte Ed25519 key or an
  uncompressed 65-byte SEC1 P-256 point. The reference is opaque and contains no
  private key bytes. An empty purpose list permits no signing. If rotation retires
  the referenced version, `c:sign/3` must refuse the request.
  """
  @callback key_snapshot(handle :: term()) ::
              {:ok,
               {key_id :: binary(), public_key :: binary(), purposes :: [Custody.purpose()],
                reference :: term()}}
              | {:error, term()}
end

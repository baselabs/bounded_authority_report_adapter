defmodule BoundedAuthorityReportAdapter.V3 do
  @moduledoc """
  The signer for contract-major 3 of the Bounded Authority Protocol: the
  `BAP3-ES256-SHA256` suite, with P-256 keys and ES256 signatures.

  This module is the ES256 sibling of `BoundedAuthorityReportAdapter`: the same four
  standard credential and historical evidence objects (`sign_report/3`, `sign_grant/3`, `sign_anchor/3`,
  `sign_key_transition/3`), the same key-handle behavior, the same error sets and the same
  signing path (resolve the key, sign through the handle, verify, assemble through the
  protocol package). The differences are the suite's:

    * **P-256 keys.** `key_snapshot/1` returns the
      65-byte uncompressed SEC1 point (`0x04 || x || y`). It must be on the curve (checked
      with the protocol package's `BoundedAuthorityProtocol.V3.EcJwk.encode_public/2`). An
      Ed25519 key, or any other shape, is refused with `{:error, :invalid_key_handle}`
      before `sign/3` is called; the major-1 entry points refuse a P-256 key the same way.
    * **Raw signatures.** `sign/3` returns the raw `r || s` form of RFC 7518 §3.4: exactly
      64 bytes, two 32-byte big-endian integers. A DER signature (what `:crypto.sign/4`
      returns for ECDSA) is refused with `{:error, :signing_failed}`; convert it in the
      handle.
    * **Low-S is the adapter's job.** After `sign/3` returns, the adapter checks that
      `0 < r < n` and `0 < s < n`, replaces `s` with `n - s` when `s > n/2`, and verifies
      the result against the public key. A handle that returns high-S still produces a
      conforming compact. The signature in the compact can therefore differ from the one
      your signing device logged in its `s` half; match the two on `r` and the message.
    * **Content assertions and action approvals.** These use the ES256 content-assertion
      profile and call `key_snapshot/1` to pin the signing key version.
    * **Local loopback.** Use the Ed25519 local-loopback profile.
    * **Issuer role attestations.** Use `sign_attested_grant/3` to require an ES256
      role attestation. `sign_grant/3` refuses the `:role_attestation` option.

  A contract-major-3 proof pairs only with a contract-major-3 grant: `sign_report/3` here
  refuses any other grant with `{:error, :invalid_report}`, as the major-1 surface does in
  the other direction.

  ## A development P-256 key handle

  The function examples use the `now` time and `BoundedAuthorityProtocol.V1` alias from the
  [README signing example](readme.html#sign-one-request). This development handle derives
  P-256 keys from their names. Its `sign/3` converts OTP's DER signature to raw `r || s`.

  ```elixir
  defmodule MyApp.DevP256Key do
    @moduledoc "Development only: derives a P-256 key from its label. Never use in production."
    @behaviour BoundedAuthorityReportAdapter

    alias BoundedAuthorityReportAdapter.Custody

    @impl true
    def key_snapshot({kind, name} = reference),
      do: {:ok, {name, public_key_of(reference), purposes(kind), reference}}

    @impl true
    def sign(purpose, message, {kind, _name} = reference) do
      with true <- purpose in purposes(kind),
           {:ok, ^purpose} <- Custody.purpose(message) do
        der = :crypto.sign(:ecdsa, :sha256, message, [private_key(reference), :prime256v1])
        BoundedAuthorityProtocol.Es256.der_to_raw(der)
      else
        _ -> {:error, :purpose_mismatch}
      end
    end

    defp purposes(:issuer), do: [:grant]
    defp purposes(:holder), do: [:holder_proof, :chain_anchor, :key_transition,
      :content_assertion, :diagnostic_probe]
    defp purposes(:reviewer), do: [:action_approval]

    # A P-256 private key is a scalar in [1, n - 1]; a SHA-256 digest is below n with
    # overwhelming probability, which is good enough for a development handle.
    defp private_key({kind, name}),
      do: :crypto.hash(:sha256, "development only: " <> Atom.to_string(kind) <> ":" <> name)

    defp public_key_of(reference) do
      {public_key, _private_key} =
        :crypto.generate_key(:ecdh, :prime256v1, private_key(reference))

      public_key
    end
  end

  ec_issuer = {MyApp.DevP256Key, {:issuer, "ec-issuer-key-1"}}
  ec_holder = {MyApp.DevP256Key, {:holder, "ec-holder-key-1"}}
  {:ok, {_, ec_holder_public, _, _}} = MyApp.DevP256Key.key_snapshot({:holder, "ec-holder-key-1"})
  {:ok, ec_holder_thumbprint} = BoundedAuthorityReportAdapter.public_key_thumbprint(ec_holder_public)

  ec_grant_input = %{
    issuer: "https://issuer.example",
    grant_id: "urn:example:grant:inspections-1",
    audiences: ["https://maintenance.example"],
    issued_at: now,
    not_before: now,
    expires_at: now + 3600,
    holder_thumbprint: ec_holder_thumbprint,
    operations: [
      %BoundedAuthorityProtocol.V3.Operation{name: "schedule_inspection", selectors: [:all]}
    ]
  }

  {:ok, %{grant: ec_grant}} = BoundedAuthorityReportAdapter.V3.sign_grant(ec_grant_input, ec_issuer)
  ```

  `BoundedAuthorityProtocol.V3`'s verify functions take the same input structs as
  `BoundedAuthorityProtocol.V1`'s (`V1.Credentials`, `V1.ExpectedRequest`,
  `V1.TrustedIssuer` and the rest), carrying P-256 public keys.
  """

  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V1.Json
  alias BoundedAuthorityProtocol.V3
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.ContentSigner
  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.Options
  alias BoundedAuthorityReportAdapter.RoleAttestationGate
  alias BoundedAuthorityReportAdapter.Telemetry

  import Bitwise

  @typedoc """
  The behavior and opaque-reference contract of `t:BoundedAuthorityReportAdapter.key_handle/0`,
  using P-256 keys: public keys are 65-byte uncompressed SEC1 points (`0x04 || x || y`)
  on the curve. Signatures are raw 64-byte `r || s`, two 32-byte big-endian integers;
  DER is refused, and the adapter normalizes high-S to low-S.
  """
  @type key_handle :: {module(), term()}

  @typedoc """
  The request fields and binding semantics of `t:BoundedAuthorityReportAdapter.report/0`,
  with a contract-major-3 grant and a P-256 holder. The canonical HTTPS URI, UUID,
  tagged JSON arguments and optional nonce rules are unchanged.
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
  Contract-major-3 envelope: unchanged input `:grant` compact JWS string plus a new
  ES256 `:proof` compact JWS string. See `t:BoundedAuthorityReportAdapter.envelope/0`.
  """
  @type envelope :: %{grant: binary(), proof: binary()}

  @typedoc """
  The checkpoint identifiers, non-negative sequence and raw 32-byte chain hash of
  `t:BoundedAuthorityReportAdapter.anchor_input/0`. The handle supplies a P-256 key;
  sequence zero and nonzero hash rules are unchanged.
  """
  @type anchor_input :: %{
          anchor_id: binary(),
          chain_id: binary(),
          sequence: non_neg_integer(),
          chain_hash: binary()
        }

  @typedoc """
  Contract-major-3 signed checkpoint. `:anchor` is an ES256 compact JWS string;
  its field role matches `t:BoundedAuthorityReportAdapter.anchor_compact/0`.
  """
  @type anchor_compact :: %{anchor: binary()}

  @typedoc """
  The optional `:bounds`, `:issued_at` (integer Unix seconds) and `:proof_id` (protocol
  identifier string) keys, defaults and keyword-list rules of `t:BoundedAuthorityReportAdapter.opts/0`.
  The shared `BoundedAuthorityProtocol.V1.Bounds` limits also apply to this suite.
  """
  @type opts :: %{
          optional(:bounds) => V1.Bounds.t() | map(),
          optional(:issued_at) => integer(),
          optional(:proof_id) => binary()
        }

  @typedoc """
  The optional `:bounds` and `:anchored_at` (integer Unix seconds) keys and defaults of
  `t:BoundedAuthorityReportAdapter.anchor_opts/0`, also accepted as a keyword list.
  """
  @type anchor_opts :: %{
          optional(:bounds) => V1.Bounds.t() | map(),
          optional(:anchored_at) => integer()
        }

  @typedoc """
  The closed errors and meanings of `t:BoundedAuthorityReportAdapter.sign_error/0`.
  Here `:invalid_report` includes a grant not of major 3; `:invalid_key_handle` includes
  a public key other than an on-curve 65-byte P-256 point. `:signing_failed` also covers
  DER signatures and out-of-range `r` or `s`. High-S is normalized, not refused.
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
  The closed errors and meanings of `t:BoundedAuthorityReportAdapter.anchor_sign_error/0`.
  The P-256 key and raw-signature differences in `t:sign_error/0` apply.
  """
  @type anchor_sign_error ::
          :invalid_anchor
          | :invalid_key_handle
          | :signing_failed
          | {:producer_error, :invalid}

  @typedoc """
  The identifiers, audience list, integer Unix-second times and raw 32-byte holder
  thumbprint of `t:BoundedAuthorityReportAdapter.grant_input/0`, with P-256 issuer/holder
  keys and `BoundedAuthorityProtocol.V3.Operation` structs. Selectors also support
  inclusive `:lte` and `:gte` bounds. Whole numbers still use `{:integer, n}`.
  """
  @type grant_input :: %{
          issuer: binary(),
          grant_id: binary(),
          audiences: [binary()],
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          holder_thumbprint: binary(),
          operations: [V3.Operation.t()]
        }

  @typedoc """
  Issuer-side options with optional `:bounds`, using the shared limits and keyword-list
  rules of `t:BoundedAuthorityReportAdapter.opts/0`. Use `sign_attested_grant/3` for
  issuer-role verification.
  """
  @type grant_opts :: %{
          optional(:bounds) => V1.Bounds.t() | map()
        }

  @typedoc """
  Options for an attested grant. `:role_attestation` contains the ES256 compact, the
  trusted P-256 attestor and optional Unix-second `:now`. Both the options and the
  nested attestation may be keyword lists. `:bounds` applies to both the attestation
  and the grant.
  """
  @type attested_grant_opts :: %{
          required(:role_attestation) =>
            %{
              required(:compact) => binary(),
              required(:attestor) => V1.HistoricalPublicKey.t(),
              optional(:now) => integer()
            }
            | keyword(),
          optional(:bounds) => V1.Bounds.t() | map()
        }

  @typedoc """
  Issuer-signed contract-major-3 grant. `:grant` is an ES256 compact JWS string for a
  P-256 holder; its role matches `t:BoundedAuthorityReportAdapter.grant_compact/0`.
  """
  @type grant_compact :: %{grant: binary()}

  @typedoc """
  The closed errors and meanings of `t:BoundedAuthorityReportAdapter.grant_sign_error/0`,
  with the P-256 key and raw-signature differences in `t:sign_error/0`.
  `:invalid_role_attestation` means `sign_grant/3` received the option, or
  `sign_attested_grant/3` received no valid issuer attestation for the snapshot key.
  """
  @type grant_sign_error ::
          :invalid_grant
          | :invalid_key_handle
          | :invalid_role_attestation
          | :signing_failed
          | {:producer_error, :invalid}

  @typedoc """
  The identifiers and integer Unix-second `:effective_at` of
  `t:BoundedAuthorityReportAdapter.transition_input/0`, except `:next_public_key` is an
  on-curve 65-byte uncompressed SEC1 P-256 point, not a 32-byte Ed25519 key.
  The retiring handle must also use P-256; the successor must be distinct.
  """
  @type transition_input :: %{
          transition_id: binary(),
          chain_id: binary(),
          effective_at: integer(),
          next_key_id: binary(),
          next_public_key: binary()
        }

  @typedoc """
  The optional `:bounds` key and keyword-list rules of
  `t:BoundedAuthorityReportAdapter.transition_opts/0`, with the same shared limits.
  """
  @type transition_opts :: %{
          optional(:bounds) => V1.Bounds.t() | map()
        }

  @typedoc """
  Contract-major-3 signed rotation. `:key_transition` is an ES256 compact JWS string;
  its role matches `t:BoundedAuthorityReportAdapter.transition_compact/0`.
  """
  @type transition_compact :: %{key_transition: binary()}

  @typedoc """
  The closed errors and meanings of
  `t:BoundedAuthorityReportAdapter.transition_sign_error/0`, with the P-256 key and
  raw-signature differences in `t:sign_error/0`. `:invalid_transition` also covers a
  successor that is not an on-curve 65-byte uncompressed P-256 point.
  """
  @type transition_sign_error ::
          :invalid_transition
          | :invalid_key_handle
          | :signing_failed
          | {:producer_error, :invalid}

  # NIST P-256 (secp256r1) group order and the integer-floor half: the
  # low-S normalization boundary (`n` is odd, so
  # `s = ⌊n/2⌋` stays untouched and `s = ⌊n/2⌋ + 1` maps to exactly `⌊n/2⌋`).
  @ec_n 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
  @ec_half_n div(@ec_n, 2)
  @scalar_bytes 32

  @doc """
  Signs an ES256 holder proof that binds an issuer-signed contract-major-3 grant to one
  request.

  Returns `{:ok, %{grant: grant_compact, proof: proof_compact}}`, with the grant passed
  through unchanged. A verifier checks the pair with
  `BoundedAuthorityProtocol.V3.check_envelope/2`.

  Before calling `sign/3`, the adapter compares the grant's holder thumbprint with
  the resolved public key, checks the proof's issue time against the grant window, and
  checks that the grant names the operation and that the arguments satisfy its selectors.
  Issuer trust, verification time and current revocation remain verifier and host checks.

  ## Parameters

  The same as `BoundedAuthorityReportAdapter.sign_report/3`, except that
  `:grant_compact` must be a contract-major-3 grant and `key_handle` must be a P-256
  handle (see the module documentation). Options: `:bounds`, `:issued_at` and
  `:proof_id`, with the same defaults, as a map or a keyword list.

  ## Errors

    * `:invalid_report`: as for `BoundedAuthorityReportAdapter.sign_report/3`, or
      `grant_compact` is not a contract-major-3 grant.
    * `:invalid_key_handle`: the handle is not a `{module, term}` pair, or `key_snapshot/1`
      failed or returned something other than a 65-byte P-256 point on the curve.
    * `:holder_key_mismatch`: the handle's public key does not match the grant's holder thumbprint.
    * `:grant_window_mismatch`: the proof's issue time is outside the grant's
      validity window, from `nbf` (inclusive) to `exp` (exclusive).
    * `:operation_mismatch`: the grant does not name the report's operation.
    * `:selector_mismatch`: the cast arguments do not satisfy the selectors of the
      grant's operation.
    * `:signing_failed`: `sign/3` failed, returned something other than 64 bytes
      (a DER signature, for example), returned `r` or `s` out of range, or returned a
      signature that does not verify against the public key.
    * `{:producer_error, :invalid}`: the protocol package refused the proof.

  ## Example

  ```elixir
  inspection = {:object, [{"asset", {:string, "pump-station-2"}}]}

  ec_report = %{
    grant_compact: ec_grant,
    operation: "schedule_inspection",
    method: "POST",
    target_uri: "https://maintenance.example/inspections",
    invocation_id: "6d7e8f90-a1b2-4c3d-8e4f-5a6b7c8d9e0f",
    cast_arguments: inspection,
    nonce: nil
  }

  {:ok, %{grant: ^ec_grant, proof: ec_proof}} =
    BoundedAuthorityReportAdapter.V3.sign_report(ec_report, ec_holder, %{issued_at: now})

  {:ok, {_, ec_issuer_public_key, _, _}} = MyApp.DevP256Key.key_snapshot({:issuer, "ec-issuer-key-1"})

  {:ok, _facts} =
    BoundedAuthorityProtocol.V3.check_envelope(
      %V1.Credentials{grant: ec_grant, proof: ec_proof},
      %V1.ExpectedRequest{
        trusted_issuer: %V1.TrustedIssuer{
          key_id: "ec-issuer-key-1",
          public_key: ec_issuer_public_key
        },
        issuer: "https://issuer.example",
        audience: "https://maintenance.example",
        method: "POST",
        target_uri: "https://maintenance.example/inspections",
        invocation_id: "6d7e8f90-a1b2-4c3d-8e4f-5a6b7c8d9e0f",
        operation: "schedule_inspection",
        cast_arguments: inspection,
        evaluation_time: now,
        clock_skew: 60,
        proof_max_age: 300,
        nonce: :not_required,
        bounds: V1.Bounds.maximum()
      }
    )

  # An Ed25519 handle cannot sign on this surface.
  BoundedAuthorityReportAdapter.V3.sign_report(ec_report, holder)
  #=> {:error, :invalid_key_handle}
  ```
  """
  @spec sign_report(report(), key_handle(), opts() | keyword()) ::
          {:ok, envelope()} | {:error, sign_error()}
  def sign_report(report, key_handle, opts \\ %{}) do
    Telemetry.sign_span(:report, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_report, :report),
           do: do_sign_report(report, key_handle, opts)
    end)
  end

  defp do_sign_report(report, key_handle, opts) do
    bounds = Map.get(opts, :bounds, %{})
    issued_at = Map.get(opts, :issued_at, System.system_time(:second))
    proof_id = Map.get(opts, :proof_id) || generate_uuid()

    with {:ok, report, grant} <- validate_report(report),
         {:ok, %{public_key: holder_public_key} = snapshot} <-
           Custody.snapshot(key_handle, :p256, :holder_proof),
         proof = build_proof(report, holder_public_key, proof_id, issued_at),
         {:ok, signing_input} <- produce_proof_signing_input(proof, bounds),
         :ok <- validate_grant_for_proof(grant, holder_public_key, issued_at),
         :ok <- validate_operation_for_proof(grant, report, bounds),
         {:ok, proof_compact} <-
           sign_and_assemble(snapshot, signing_input, bounds) do
      {:ok, %{grant: report.grant_compact, proof: proof_compact}}
    end
  end

  @doc """
  Signs a contract-major-3 grant with a P-256 issuer key.

  Returns `{:ok, %{grant: grant_compact}}`. A verifier checks it with
  `BoundedAuthorityProtocol.V3.verify_grant/3`, or with a holder proof through
  `BoundedAuthorityProtocol.V3.check_envelope/2`.

  The key version must allow `:grant`. The grant header uses the snapshot's key ID.
  Use `sign_attested_grant/3` to require evidence of the issuer role.

  ## Parameters

    * `grant_input`: as for `BoundedAuthorityReportAdapter.sign_grant/3`, with
      `:operations` a non-empty list of `BoundedAuthorityProtocol.V3.Operation` structs and
      `:holder_thumbprint` the holder's raw 32-byte RFC 7638 thumbprint (over the EC
      members for a P-256 holder key).
    * `key_handle`: the issuer's P-256 handle; calls `key_snapshot/1` and `sign/3`.
    * `opts`: a map or a keyword list with `:bounds`, passed unchanged to the protocol
      package; default `%{}`. Options follow the rules in
      `BoundedAuthorityReportAdapter`'s "Options" section.

  ## Errors

    * `:invalid_grant`: as for `BoundedAuthorityReportAdapter.sign_grant/3`, including
      invalid options (see "Options" in `BoundedAuthorityReportAdapter`).
    * `:invalid_key_handle`: the handle is not a `{module, term}` pair, has no
      `key_snapshot/1`, or returned a malformed snapshot or one that lacks `:grant`.
    * `:invalid_role_attestation` when `opts` contains `:role_attestation` with any value.
    * `:signing_failed`: as for `sign_report/3` on this surface.
    * `{:producer_error, :invalid}`: the protocol package refused the grant. With protocol
      1.0 this includes a selector value or range bound (`lte`, `gte`) that holds a
      float-tagged whole number, as in `BoundedAuthorityReportAdapter.sign_grant/3`.

  ## Example

  ```elixir
  grant_input = %{
    issuer: "https://issuer.example",
    grant_id: "urn:example:grant:inspections-2",
    audiences: ["https://maintenance.example"],
    issued_at: now,
    not_before: now,
    expires_at: now + 3600,
    holder_thumbprint: ec_holder_thumbprint,
    operations: [%BoundedAuthorityProtocol.V3.Operation{name: "close_ticket", selectors: [:all]}]
  }

  {:ok, %{grant: _grant}} = BoundedAuthorityReportAdapter.V3.sign_grant(grant_input, ec_issuer)

  BoundedAuthorityReportAdapter.V3.sign_grant(grant_input, ec_holder)
  #=> {:error, :invalid_key_handle}
  ```
  """
  @spec sign_grant(grant_input(), key_handle(), grant_opts() | keyword()) ::
          {:ok, grant_compact()} | {:error, grant_sign_error()}
  def sign_grant(grant_input, key_handle, opts \\ %{}) do
    sign_grant_with_options(grant_input, key_handle, opts, false)
  end

  @doc """
  Signs a contract-major-3 grant after verifying an ES256 attestation of the issuer role.

  Takes the same grant input, P-256 key handle and optional `:bounds` as `sign_grant/3`.
  Pass the `bap-role-attestation-es256/1` compact and the trusted attestor as `:compact`
  and `:attestor` in the required `:role_attestation` option. The attestor is a
  `BoundedAuthorityProtocol.V1.HistoricalPublicKey` with a P-256 public key and validity
  window. Set `:now` to the verification time in Unix seconds. It defaults to the
  current time.

  The adapter checks the attestation against the key ID and public key from the same
  snapshot it uses to sign. A missing, malformed or refused attestation or a role other
  than `"issuer"` returns `{:error, :invalid_role_attestation}` before `sign/3` is called.
  The function uses the `:grant` purpose and returns the same result as `sign_grant/3`.
  See [An attested issuer role](grants-and-roles.html#an-attested-issuer-role) for a
  complete signing example.

  ```elixir
  BoundedAuthorityReportAdapter.V3.sign_attested_grant(ec_grant_input, ec_issuer, %{})
  #=> {:error, :invalid_role_attestation}
  ```
  """
  @doc since: "2.2.0"
  @spec sign_attested_grant(grant_input(), key_handle(), attested_grant_opts() | keyword()) ::
          {:ok, grant_compact()} | {:error, grant_sign_error()}
  def sign_attested_grant(grant_input, key_handle, opts) do
    sign_grant_with_options(grant_input, key_handle, opts, true)
  end

  defp sign_grant_with_options(grant_input, key_handle, opts, attested?) do
    Telemetry.sign_span(:grant, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_grant, :grant),
           :ok <- check_attestation_option(opts, attested?),
           do: do_sign_grant(grant_input, key_handle, opts)
    end)
  end

  defp check_attestation_option(opts, attested?) do
    if Map.has_key?(opts, :role_attestation) == attested?,
      do: :ok,
      else: {:error, :invalid_role_attestation}
  end

  defp do_sign_grant(grant_input, key_handle, opts) do
    bounds = Map.get(opts, :bounds, %{})

    with {:ok, snapshot} <- Custody.snapshot(key_handle, :p256, :grant),
         :ok <- RoleAttestationGate.verify(opts, snapshot, bounds, :p256),
         {:ok, grant} <- build_grant(grant_input, snapshot.key_id),
         {:ok, signing_input} <- produce_grant_signing_input(grant, bounds),
         {:ok, grant_compact} <- sign_and_assemble(snapshot, signing_input, bounds) do
      {:ok, %{grant: grant_compact}}
    end
  end

  @doc """
  Signs a contract-major-3 boundary anchor with a P-256 key.

  Returns `{:ok, %{anchor: anchor_compact}}`. A verifier checks it with
  `BoundedAuthorityProtocol.V3.verify_historical_anchor/3`. As on the major-1 surface
  (`BoundedAuthorityReportAdapter.sign_anchor/3`), the key id and public key come from
  one `key_snapshot/1` call, and key material in the input is ignored.

  ## Parameters

  The same as `BoundedAuthorityReportAdapter.sign_anchor/3`, with a P-256 handle. Options:
  `:anchored_at` and `:bounds`, with the same defaults.

  ## Errors

    * `:invalid_anchor`: as for `BoundedAuthorityReportAdapter.sign_anchor/3`.
    * `:invalid_key_handle`: the handle is not a `{module, term}` pair, has no
      `key_snapshot/1`, or returned an empty key id or a key that is not a 65-byte P-256
      point on the curve.
    * `:signing_failed`: as for `sign_report/3` on this surface.
    * `{:producer_error, :invalid}`: the protocol package refused the anchor.

  ## Example

  ```elixir
  {:ok, %{anchor: _anchor}} =
    BoundedAuthorityReportAdapter.V3.sign_anchor(
      %{
        anchor_id: "urn:example:anchor:maintenance-log-7",
        chain_id: "urn:example:chain:maintenance-log",
        sequence: 7,
        chain_hash: :crypto.hash(:sha256, "maintenance log entries 1 through 7")
      },
      {MyApp.DevP256Key, {:holder, "ec-chain-key-1"}},
      %{anchored_at: now}
    )
  ```
  """
  @spec sign_anchor(anchor_input(), key_handle(), anchor_opts() | keyword()) ::
          {:ok, anchor_compact()} | {:error, anchor_sign_error()}
  def sign_anchor(anchor_input, key_handle, opts \\ %{}) do
    Telemetry.sign_span(:anchor, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_anchor, :anchor),
           do: do_sign_anchor(anchor_input, key_handle, opts)
    end)
  end

  defp do_sign_anchor(anchor_input, key_handle, opts) do
    bounds = Map.get(opts, :bounds, %{})
    anchored_at = Map.get(opts, :anchored_at, System.system_time(:second))

    with {:ok, %{key_id: key_id, public_key: public_key} = snapshot} <-
           Custody.snapshot(key_handle, :p256, :chain_anchor),
         {:ok, anchor} <- build_anchor(anchor_input, public_key, key_id, anchored_at),
         {:ok, signing_input} <- produce_anchor_signing_input(anchor, bounds),
         {:ok, anchor_compact} <-
           sign_and_assemble(snapshot, signing_input, bounds) do
      {:ok, %{anchor: anchor_compact}}
    end
  end

  @doc """
  Signs a contract-major-3 key transition: the retiring P-256 key's signed statement
  naming its successor.

  Returns `{:ok, %{key_transition: compact}}`. A verifier checks it with
  `BoundedAuthorityProtocol.V3.verify_key_transition/4`. As on the major-1 surface
  (`BoundedAuthorityReportAdapter.sign_key_transition/3`), the current key's id and public
  key come from one `key_snapshot/1` call. The version must allow `:key_transition`. The successor must also
  be a P-256 key.

  ## Parameters

  The same as `BoundedAuthorityReportAdapter.sign_key_transition/3`, except that
  `:next_public_key` is the successor's 65-byte uncompressed P-256 point and the handle is
  a P-256 handle. Options: `:bounds`.

  ## Errors

    * `:invalid_transition`: `transition_input` is not a map, a field is missing or of
      the wrong basic type, or `:next_public_key` is not a 65-byte P-256 point on the
      curve.
    * `:invalid_key_handle`: as for `sign_anchor/3` on this surface.
    * `:signing_failed`: as for `sign_report/3` on this surface.
    * `{:producer_error, :invalid}`: the protocol package refused the transition, for
      example a successor equal to the current key.

  ## Example

  ```elixir
  {:ok, {_, next_public_key, _, _}} = MyApp.DevP256Key.key_snapshot({:holder, "ec-chain-key-2"})

  {:ok, %{key_transition: _compact}} =
    BoundedAuthorityReportAdapter.V3.sign_key_transition(
      %{
        transition_id: "urn:example:transition:maintenance-log-1",
        chain_id: "urn:example:chain:maintenance-log",
        effective_at: now,
        next_key_id: "ec-chain-key-2",
        next_public_key: next_public_key
      },
      {MyApp.DevP256Key, {:holder, "ec-chain-key-1"}}
    )
  ```
  """
  @spec sign_key_transition(transition_input(), key_handle(), transition_opts() | keyword()) ::
          {:ok, transition_compact()} | {:error, transition_sign_error()}
  def sign_key_transition(transition_input, key_handle, opts \\ %{}) do
    Telemetry.sign_span(:key_transition, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_transition, :key_transition),
           do: do_sign_key_transition(transition_input, key_handle, opts)
    end)
  end

  defp do_sign_key_transition(transition_input, key_handle, opts) do
    bounds = Map.get(opts, :bounds, %{})

    with {:ok, %{key_id: current_key_id, public_key: current_public_key} = snapshot} <-
           Custody.snapshot(key_handle, :p256, :key_transition),
         {:ok, transition} <-
           build_key_transition(transition_input, current_key_id, current_public_key),
         {:ok, signing_input} <- produce_key_transition_signing_input(transition, bounds),
         {:ok, compact} <-
           sign_and_assemble(snapshot, signing_input, bounds) do
      {:ok, %{key_transition: compact}}
    end
  end

  @doc """
  Signs a content assertion under the ES256 sibling profile.

  Uses the payload fields and options of `BoundedAuthorityReportAdapter.sign_content_assertion/3`.
  The handle supplies an immutable P-256 signing reference through
  `c:BoundedAuthorityReportAdapter.key_snapshot/1`. The adapter normalizes the raw signature
  to low-S and checks the compact with
  `BoundedAuthorityProtocol.ContentAssertion.ES256.V1.verify_assertion/2` before returning it.

  ```elixir
  alias BoundedAuthorityProtocol.ContentAssertion.ES256.V1, as: Content

  {:ok, digest} = Content.content_digest("inspection checklist", %{})

  {:ok, %{content_assertion: compact}} =
    BoundedAuthorityReportAdapter.V3.sign_content_assertion(
      %{
        jti: "checklist-1",
        iss: "maintenance",
        aud: "inspection-service",
        sub: "checklist",
        profile: "inspection-checklist/1",
        profile_digest: :crypto.hash(:sha256, "checklist schema"),
        content_digest: digest,
        gen: 1,
        prev: <<0::256>>,
        iat: now,
        nbf: now,
        exp: now + 60
      },
      ec_holder
    )

  {:ok, %{content_digest: ^digest}} = Content.decode_assertion(compact, %{})
  ```
  The `bap-action-approval/1` profile is produced only by `sign_action_approval/3`.

  """
  @spec sign_content_assertion(
          Adapter.content_assertion_input(),
          key_handle(),
          Adapter.content_assertion_opts() | keyword()
        ) ::
          {:ok, Adapter.content_assertion_compact()}
          | {:error, Adapter.content_assertion_sign_error()}
  def sign_content_assertion(input, key_handle, opts \\ %{}) do
    Telemetry.sign_span(:content_assertion, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_content_assertion, :content_assertion),
           :ok <- ContentSigner.standalone_profile(input) do
        sign_content(input, key_handle, Map.get(opts, :bounds, %{}), :content_assertion)
      end
    end)
  end

  @doc """
  Signs one action approval record with the ES256 content-assertion profile.

  Uses the input, options and error contract of `BoundedAuthorityReportAdapter.sign_action_approval/3`,
  with a P-256 signing reference from `c:BoundedAuthorityReportAdapter.key_snapshot/1`.
  The version must allow `:action_approval`.
  Verify the returned bytes with `BoundedAuthorityProtocol.ActionApproval.V1.verify_es256/3`.

  ```elixir
  alias BoundedAuthorityProtocol.ActionApproval.V1, as: Approval

  approver = {MyApp.DevP256Key, {:reviewer, "ec-reviewer-key-1"}}

  record = %Approval.Record{
    request_id: "catalog-update-1",
    revision_digest: :crypto.hash(:sha256, "prepared catalog revision"),
    subject: "catalog",
    action: "publish",
    resources: ["catalog-index", "catalog-summary"],
    approver_role: "editor"
  }

  {:ok, %{record: record_bytes, content_assertion: _compact}} =
    BoundedAuthorityReportAdapter.V3.sign_action_approval(
      %{record: record, jti: "approval-1", iss: "editor-1", aud: "catalog-service",
        iat: now, nbf: now, exp: now + 60},
      approver
    )

  {:ok, ^record} = Approval.decode_record(record_bytes)
  ```
  """
  @spec sign_action_approval(
          Adapter.action_approval_input(),
          key_handle(),
          Adapter.action_approval_opts() | keyword()
        ) ::
          {:ok, Adapter.action_approval_compact()}
          | {:error, Adapter.action_approval_sign_error()}
  def sign_action_approval(input, key_handle, opts \\ %{}) do
    Telemetry.sign_span(:action_approval, fn ->
      ContentSigner.approval(input, opts, &sign_content(&1, key_handle, &2, :action_approval))
    end)
  end

  defp sign_content(input, handle, bounds, purpose) do
    with {:ok, snapshot} <- Custody.snapshot(handle, :p256, purpose) do
      ContentSigner.produce(
        input,
        snapshot,
        bounds,
        :es256,
        &sign_low_s(snapshot, &1),
        &verify_es256/3
      )
    end
  end

  defp sign_low_s(snapshot, message) do
    with {:ok, signature} <- Custody.sign(snapshot, message) do
      canonicalize_low_s(signature)
    end
  end

  # The ES256 signing tail: sign through the handle, check the range of r and s, normalize to
  # low-S, verify the normalized bytes against the snapshot key and assemble. The protocol's
  # assembler accepts any 64-byte signature, so the range and low-S checks belong here.
  #
  # The verification is independent of the protocol's own ES256 verifier, and a test compares
  # the two. Every backend exception becomes the closed error.

  defp sign_and_assemble(snapshot, signing_input, bounds) do
    with {:ok, signature} <- Custody.sign(snapshot, signing_input.message),
         {:ok, canonical} <- canonicalize_low_s(signature),
         :ok <- verify_es256(signing_input.message, canonical, snapshot.public_key) do
      case V3.assemble_compact(signing_input, canonical, bounds) do
        {:ok, compact} -> {:ok, compact}
        {:error, :invalid} -> {:error, {:producer_error, :invalid}}
      end
    end
  end

  # The raw r and s are range-checked before any arithmetic: for s >= n the subtraction would
  # be negative and could not be encoded, which would break the "never a raise" contract.
  defp canonicalize_low_s(<<r::binary-@scalar_bytes, s::binary-@scalar_bytes>>) do
    ri = :binary.decode_unsigned(r)
    si = :binary.decode_unsigned(s)

    if ri > 0 and ri < @ec_n and si > 0 and si < @ec_n do
      canonical_s = if si > @ec_half_n, do: @ec_n - si, else: si
      {:ok, r <> unsigned_big_32(canonical_s)}
    else
      {:error, :signing_failed}
    end
  end

  defp canonicalize_low_s(_signature), do: {:error, :signing_failed}

  defp verify_es256(message, <<r::binary-@scalar_bytes, s::binary-@scalar_bytes>>, public_key) do
    ri = :binary.decode_unsigned(r)
    si = :binary.decode_unsigned(s)

    backend_ok =
      ri > 0 and ri < @ec_n and si > 0 and si <= @ec_half_n and
        :crypto.verify(
          :ecdsa,
          :sha256,
          message,
          der_signature(r, s),
          [public_key, :prime256v1]
        )

    if backend_ok, do: :ok, else: {:error, :signing_failed}
  rescue
    _backend_failure -> {:error, :signing_failed}
  catch
    _kind, _reason -> {:error, :signing_failed}
  end

  defp verify_es256(_message, _signature, _public_key), do: {:error, :signing_failed}

  # Minimal DER ECDSA-Sig-Value (an internal backend spelling only): SEQUENCE
  # over minimal-octet INTEGERs, a leading 0x00 sign guard when a scalar's
  # high bit is set (≈50% of scalars: omitting it fails valid signatures
  # against their own key), short-form lengths only (each INTEGER content is
  # at most 33 bytes, so the long form is unreachable by construction).
  defp der_signature(r, s) do
    body = der_integer(r) <> der_integer(s)
    <<48, der_length(byte_size(body))::binary, body::binary>>
  end

  defp der_integer(bytes) do
    minimal = trim_leading_zeros(bytes, 0)
    first = :binary.first(minimal)

    content =
      if first >= 0x80 do
        <<0>> <> minimal
      else
        minimal
      end

    <<2, der_length(byte_size(content))::binary, content::binary>>
  end

  defp trim_leading_zeros(<<0, rest::binary>>, acc) when acc < @scalar_bytes - 1,
    do: trim_leading_zeros(rest, acc + 1)

  defp trim_leading_zeros(bytes, _acc) when bytes != <<>>,
    do: bytes

  defp der_length(len) when len < 128, do: <<len>>

  defp unsigned_big_32(int) do
    bytes = :binary.encode_unsigned(int)
    String.duplicate(<<0>>, @scalar_bytes - byte_size(bytes)) <> bytes
  end

  # ---------------------------------------------------------------------------
  # Input validation + struct building (the major-1 surface's shapes, with
  # the v3 divergences: the mixed-major fail-fast gate, %V3.Proof{}/%V3.Grant{},
  # and the 65-byte successor pre-check).
  # ---------------------------------------------------------------------------

  defp validate_grant_for_proof(grant, public_key, issued_at) do
    with {:ok, thumbprint} <- Adapter.public_key_thumbprint(public_key),
         true <- thumbprint == grant.holder_thumbprint do
      if grant.not_before <= issued_at and issued_at < grant.expires_at,
        do: :ok,
        else: {:error, :grant_window_mismatch}
    else
      false -> {:error, :holder_key_mismatch}
      {:error, :invalid} -> {:error, :invalid_key_handle}
    end
  end

  # The grant must name the proof's operation, and the cast arguments must satisfy that
  # operation's selectors, before custody signs. The verifier repeats both checks.
  defp validate_operation_for_proof(grant, report, bounds) do
    case Enum.filter(grant.operations, &(&1.name == report.operation)) do
      [operation] ->
        case V3.Selector.match_all(operation.selectors, report.cast_arguments, bounds) do
          :ok -> :ok
          {:error, :invalid} -> {:error, :selector_mismatch}
        end

      _absent ->
        {:error, :operation_mismatch}
    end
  end

  defp validate_report(report) when is_map(report) do
    with {:ok, grant_compact} <- required_binary(report, :grant_compact),
         {:ok, grant} <- decode_report_grant(grant_compact),
         {:ok, operation} <- required_binary(report, :operation),
         {:ok, method} <- required_binary(report, :method),
         {:ok, target_uri} <- required_binary(report, :target_uri),
         {:ok, invocation_id} <- required_binary(report, :invocation_id),
         cast_arguments = Map.get(report, :cast_arguments),
         :ok <- validate_cast_arguments(cast_arguments),
         nonce = Map.get(report, :nonce),
         :ok <- validate_nonce(nonce) do
      {:ok,
       %{
         grant_compact: grant_compact,
         operation: operation,
         method: method,
         target_uri: target_uri,
         invocation_id: invocation_id,
         cast_arguments: cast_arguments,
         nonce: nonce
       }, grant}
    end
  end

  defp validate_report(_report), do: {:error, :invalid_report}

  defp decode_report_grant(grant_compact) do
    case V3.decode_grant(grant_compact, %{}) do
      {:ok, grant} -> {:ok, grant}
      {:error, :invalid} -> {:error, :invalid_report}
    end
  end

  defp required_binary(input, key) do
    case Map.fetch(input, key) do
      {:ok, value} when is_binary(value) -> {:ok, value}
      _ -> {:error, :invalid_report}
    end
  end

  defp validate_cast_arguments(nil), do: {:error, :invalid_report}
  defp validate_cast_arguments(_value), do: :ok

  defp validate_nonce(nil), do: :ok
  defp validate_nonce(nonce) when is_binary(nonce), do: :ok
  defp validate_nonce(_nonce), do: {:error, :invalid_report}

  defp build_proof(report, holder_public_key, proof_id, issued_at) do
    %V3.Proof{
      holder_public_key: holder_public_key,
      proof_id: proof_id,
      method: report.method,
      target_uri: report.target_uri,
      issued_at: issued_at,
      nonce: report.nonce,
      invocation_id: report.invocation_id,
      operation: report.operation,
      grant_compact: report.grant_compact,
      cast_arguments: report.cast_arguments
    }
  end

  defp produce_proof_signing_input(proof, bounds) do
    case V3.proof_signing_input(proof, bounds) do
      {:ok, signing_input} -> {:ok, signing_input}
      {:error, :invalid} -> {:error, {:producer_error, :invalid}}
    end
  end

  defp build_grant(grant_input, key_id) when is_map(grant_input) do
    with {:ok, issuer} <- required_grant_binary(grant_input, :issuer),
         {:ok, grant_id} <- required_grant_binary(grant_input, :grant_id),
         {:ok, audiences} <- required_grant_audiences(grant_input),
         {:ok, issued_at} <- required_grant_integer(grant_input, :issued_at),
         {:ok, not_before} <- required_grant_integer(grant_input, :not_before),
         {:ok, expires_at} <- required_grant_integer(grant_input, :expires_at),
         {:ok, holder_thumbprint} <- required_grant_binary(grant_input, :holder_thumbprint),
         {:ok, operations} <- required_grant_operations(grant_input) do
      {:ok,
       %V3.Grant{
         key_id: key_id,
         issuer: issuer,
         grant_id: grant_id,
         audiences: audiences,
         issued_at: issued_at,
         not_before: not_before,
         expires_at: expires_at,
         holder_thumbprint: holder_thumbprint,
         operations: operations
       }}
    end
  end

  defp build_grant(_grant_input, _key_id), do: {:error, :invalid_grant}

  defp required_grant_binary(grant_input, key) do
    case Map.fetch(grant_input, key) do
      {:ok, value} when is_binary(value) -> {:ok, value}
      _ -> {:error, :invalid_grant}
    end
  end

  defp required_grant_integer(grant_input, key) do
    case Map.fetch(grant_input, key) do
      {:ok, value} when is_integer(value) -> {:ok, value}
      _ -> {:error, :invalid_grant}
    end
  end

  defp required_grant_audiences(grant_input) do
    # An improper list (["a" | :tail]) passes is_list/1 and raises inside Enum.all?/2.
    case Map.fetch(grant_input, :audiences) do
      {:ok, audiences} when is_list(audiences) and audiences != [] ->
        if proper_list?(audiences) and Enum.all?(audiences, &is_binary/1),
          do: {:ok, audiences},
          else: {:error, :invalid_grant}

      _ ->
        {:error, :invalid_grant}
    end
  end

  defp proper_list?([]), do: true

  defp proper_list?([_head | rest]), do: proper_list?(rest)

  defp proper_list?(_improper), do: false

  defp required_grant_operations(grant_input) do
    case Map.fetch(grant_input, :operations) do
      {:ok, operations} when is_list(operations) and operations != [] -> {:ok, operations}
      _ -> {:error, :invalid_grant}
    end
  end

  defp produce_grant_signing_input(grant, bounds) do
    case V3.grant_signing_input(grant, bounds) do
      {:ok, signing_input} -> {:ok, signing_input}
      {:error, :invalid} -> {:error, {:producer_error, :invalid}}
    end
  end

  defp build_anchor(anchor_input, public_key, key_id, anchored_at) when is_map(anchor_input) do
    with {:ok, anchor_id} <- required_anchor_binary(anchor_input, :anchor_id),
         {:ok, chain_id} <- required_anchor_binary(anchor_input, :chain_id),
         {:ok, sequence} <- required_sequence(anchor_input, :sequence),
         {:ok, chain_hash} <- required_anchor_binary(anchor_input, :chain_hash) do
      {:ok,
       %V1.BoundaryAnchor{
         anchor_id: anchor_id,
         anchored_at: anchored_at,
         chain_id: chain_id,
         sequence: sequence,
         chain_hash: chain_hash,
         key_id: key_id,
         public_key: public_key
       }}
    end
  end

  defp build_anchor(_anchor_input, _public_key, _key_id, _anchored_at),
    do: {:error, :invalid_anchor}

  defp required_anchor_binary(anchor_input, key) do
    case Map.fetch(anchor_input, key) do
      {:ok, value} when is_binary(value) -> {:ok, value}
      _ -> {:error, :invalid_anchor}
    end
  end

  defp required_sequence(anchor_input, key) do
    case Map.fetch(anchor_input, key) do
      {:ok, value} when is_integer(value) and value >= 0 -> {:ok, value}
      _ -> {:error, :invalid_anchor}
    end
  end

  defp produce_anchor_signing_input(anchor, bounds) do
    case V3.boundary_anchor_signing_input(anchor, bounds) do
      {:ok, signing_input} -> {:ok, signing_input}
      {:error, :invalid} -> {:error, {:producer_error, :invalid}}
    end
  end

  # next_public_key gets the same point validation as the resolved keys
  # (the resolvers' fail-fast rule, v3-shaped): the successor of a v3 chain
  # key is itself a v3 chain key.
  defp build_key_transition(transition_input, current_key_id, current_public_key)
       when is_map(transition_input) do
    with {:ok, transition_id} <- required_transition_binary(transition_input, :transition_id),
         {:ok, chain_id} <- required_transition_binary(transition_input, :chain_id),
         {:ok, effective_at} <- required_transition_integer(transition_input, :effective_at),
         {:ok, next_key_id} <- required_transition_binary(transition_input, :next_key_id),
         {:ok, next_public_key} <- required_transition_public_key(transition_input) do
      {:ok,
       %V1.KeyTransition{
         transition_id: transition_id,
         chain_id: chain_id,
         effective_at: effective_at,
         current_key_id: current_key_id,
         current_public_key: current_public_key,
         next_key_id: next_key_id,
         next_public_key: next_public_key
       }}
    end
  end

  defp build_key_transition(_transition_input, _current_key_id, _current_public_key),
    do: {:error, :invalid_transition}

  defp required_transition_binary(transition_input, key) do
    case Map.fetch(transition_input, key) do
      {:ok, value} when is_binary(value) -> {:ok, value}
      _ -> {:error, :invalid_transition}
    end
  end

  defp required_transition_integer(transition_input, key) do
    case Map.fetch(transition_input, key) do
      {:ok, value} when is_integer(value) -> {:ok, value}
      _ -> {:error, :invalid_transition}
    end
  end

  defp required_transition_public_key(transition_input) do
    case Map.fetch(transition_input, :next_public_key) do
      {:ok, value} ->
        case Custody.key_suite(value) do
          :p256 -> {:ok, value}
          _ -> {:error, :invalid_transition}
        end

      :error ->
        {:error, :invalid_transition}
    end
  end

  defp produce_key_transition_signing_input(transition, bounds) do
    case V3.key_transition_signing_input(transition, bounds) do
      {:ok, signing_input} -> {:ok, signing_input}
      {:error, :invalid} -> {:error, {:producer_error, :invalid}}
    end
  end

  # The same boundary check as the major-1 surface (BoundedAuthorityReportAdapter.Options):
  # only the keys this kind of entry point accepts, each with a value of the right kind;
  # anything else is the entry point's closed input error, before any callback.
  defp normalize_opts(opts, input_error, object) do
    case Options.normalize(opts, Options.schema(object)) do
      {:ok, opts} -> {:ok, opts}
      {:error, :role_attestation} -> {:error, :invalid_role_attestation}
      {:error, _option} -> {:error, input_error}
    end
  end

  defp generate_uuid do
    <<b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15>> =
      :crypto.strong_rand_bytes(16)

    versioned_byte = (b6 &&& 0x0F) ||| 0x40
    varianted_byte = (b8 &&& 0x3F) ||| 0x80

    <<b0, b1, b2, b3, b4, b5, versioned_byte, b7, varianted_byte, b9, b10, b11, b12, b13, b14,
      b15>>
    |> Base.encode16(case: :lower)
    |> format_uuid_hex()
  end

  defp format_uuid_hex(
         <<a::binary-size(8), b::binary-size(4), c::binary-size(4), d::binary-size(4),
           e::binary-size(12)>>
       ) do
    "#{a}-#{b}-#{c}-#{d}-#{e}"
  end
end

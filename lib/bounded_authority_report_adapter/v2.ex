defmodule BoundedAuthorityReportAdapter.V2 do
  @moduledoc """
  The signer for contract-major 2 of the Bounded Authority Protocol: Ed25519 keys and grants
  that can limit a number with `lte` and `gte` selectors.

  Use this module when your verifier accepts contract-major 2, or when the grant is used
  with a profile that requires it, such as detached artifacts, delegation or agent
  sessions. The functions take the same key handles, options and input fields as
  `BoundedAuthorityReportAdapter`, and return the same results and errors.

  Grant operations here are `BoundedAuthorityProtocol.V2.Operation` structs. A
  contract-major-2 proof pairs only with a contract-major-2, offline or delegated grant.
  `sign_report/3` refuses any other grant with `{:error, :invalid_report}`. The major is
  never read from a credential.

  The function examples continue the [README signing example](readme.html#sign-one-request).
  """

  alias BoundedAuthorityProtocol.V2, as: Protocol
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.Ed25519Signer

  @typedoc """
  The grant fields of `t:BoundedAuthorityReportAdapter.grant_input/0`, with `:operations` as
  a non-empty list of `BoundedAuthorityProtocol.V2.Operation` structs. Selectors are `:all`,
  `:equals`, `:one_of`, `:lte` and `:gte`.
  """
  @type grant_input :: %{
          issuer: binary(),
          grant_id: binary(),
          audiences: [binary()],
          issued_at: integer(),
          not_before: integer(),
          expires_at: integer(),
          holder_thumbprint: binary(),
          operations: [BoundedAuthorityProtocol.V2.Operation.t()]
        }

  @doc """
  Signs a contract-major-2 holder proof that binds a grant to one request.

  Parameters, options, results and errors are those of
  `BoundedAuthorityReportAdapter.sign_report/3`. The grant can be one of three kinds. Each
  has its own verifier:

  | Grant | Verify with |
  |---|---|
  | From `sign_grant/3` | `BoundedAuthorityProtocol.V2.check_envelope/2` |
  | From `BoundedAuthorityReportAdapter.sign_offline_grant/3` | `BoundedAuthorityProtocol.OfflineGrant.check_envelope/2` |
  | From `BoundedAuthorityReportAdapter.sign_delegated_grant/3` | `BoundedAuthorityProtocol.Delegation.check_envelope/4` |

  Before it calls the key handle to sign, the adapter compares the grant with the holder
  key, the proof's issue time, the operation and the arguments. For a delegated grant it
  checks only the last link. The receiver checks the chain.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityReportAdapter.V2, as: SignerV2

  {:ok, %{grant: export_grant}} =
    SignerV2.sign_grant(
      %{
        issuer: "https://issuer.example",
        grant_id: "urn:example:grant:export-1",
        audiences: ["https://records.example"],
        issued_at: now,
        not_before: now,
        expires_at: now + 3600,
        holder_thumbprint: holder_thumbprint,
        operations: [
          %V2.Operation{name: "export_rows", selectors: [{:lte, ["rows"], {:integer, 500}}]}
        ]
      },
      issuer
    )

  report = %{
    grant_compact: export_grant,
    operation: "export_rows",
    method: "POST",
    target_uri: "https://records.example/export",
    invocation_id: "ab1c2d3e-4f5a-4b6c-8d7e-8f90ab1c2d3e",
    cast_arguments: {:object, [{"rows", {:integer, 200}}]},
    nonce: nil
  }

  {:ok, %{proof: _proof}} = SignerV2.sign_report(report, holder, issued_at: now)

  SignerV2.sign_report(
    %{report | cast_arguments: {:object, [{"rows", {:integer, 900}}]}},
    holder,
    issued_at: now
  )
  #=> {:error, :selector_mismatch}
  ```
  """
  @doc since: "2.1.0"
  @spec sign_report(Adapter.report(), Adapter.key_handle(), Adapter.opts() | keyword()) ::
          {:ok, Adapter.envelope()} | {:error, Adapter.sign_error()}
  def sign_report(report, key_handle, opts \\ %{}),
    do: Ed25519Signer.report(report, key_handle, opts, Protocol)

  @doc """
  Signs a contract-major-2 grant.

  Parameters, options, results and errors are those of
  `BoundedAuthorityReportAdapter.sign_grant/3`, including the optional `:role_attestation`.
  A verifier checks the grant with `BoundedAuthorityProtocol.V2.verify_grant/3`. The key
  version must allow `:grant`.

  ## Example

  ```elixir
  alias BoundedAuthorityProtocol.V2

  {:ok, %{grant: compact}} =
    BoundedAuthorityReportAdapter.V2.sign_grant(
      %{
        issuer: "https://issuer.example",
        grant_id: "urn:example:grant:thermostat-1",
        audiences: ["https://building.example"],
        issued_at: now,
        not_before: now,
        expires_at: now + 3600,
        holder_thumbprint: holder_thumbprint,
        operations: [
          %V2.Operation{
            name: "set_temperature",
            selectors: [
              {:gte, ["celsius"], {:integer, 18}},
              {:lte, ["celsius"], {:integer, 24}}
            ]
          }
        ]
      },
      issuer
    )

  # A contract-major-1 decoder refuses the grant.
  V1.decode_grant(compact, %{})
  #=> {:error, :invalid}
  ```
  """
  @doc since: "2.1.0"
  @spec sign_grant(grant_input(), Adapter.key_handle(), Adapter.grant_opts() | keyword()) ::
          {:ok, Adapter.grant_compact()} | {:error, Adapter.grant_sign_error()}
  def sign_grant(grant_input, key_handle, opts \\ %{}),
    do: Ed25519Signer.grant(grant_input, key_handle, opts, Protocol)

  @doc """
  Signs a contract-major-2 boundary anchor.

  Parameters, options, results and errors are those of
  `BoundedAuthorityReportAdapter.sign_anchor/3`. A verifier checks the anchor with
  `BoundedAuthorityProtocol.V2.verify_historical_anchor/3`.

  ## Example

  ```elixir
  chain_key = {MyApp.DevKey, {:holder, "audit-chain-key-1"}}

  {:ok, %{anchor: _anchor}} =
    BoundedAuthorityReportAdapter.V2.sign_anchor(
      %{
        anchor_id: "urn:example:anchor:audit-log-43",
        chain_id: "urn:example:chain:audit-log",
        sequence: 43,
        chain_hash: :crypto.hash(:sha256, "audit log entries 1 through 43")
      },
      chain_key,
      anchored_at: now
    )

  BoundedAuthorityReportAdapter.V2.sign_anchor(%{anchor_id: "urn:example:anchor:44"}, chain_key)
  #=> {:error, :invalid_anchor}
  ```
  """
  @doc since: "2.1.0"
  @spec sign_anchor(
          Adapter.anchor_input(),
          Adapter.key_handle(),
          Adapter.anchor_opts() | keyword()
        ) ::
          {:ok, Adapter.anchor_compact()} | {:error, Adapter.anchor_sign_error()}
  def sign_anchor(anchor_input, key_handle, opts \\ %{}),
    do: Ed25519Signer.anchor(anchor_input, key_handle, opts, Protocol)

  @doc """
  Signs a contract-major-2 key transition.

  Parameters, options, results and errors are those of
  `BoundedAuthorityReportAdapter.sign_key_transition/3`. A verifier checks the transition
  with `BoundedAuthorityProtocol.V2.verify_key_transition/4`.

  ## Example

  ```elixir
  current_key = {MyApp.DevKey, {:holder, "audit-chain-key-1"}}
  {:ok, {_, next_public_key, _, _}} = MyApp.DevKey.key_snapshot({:holder, "audit-chain-key-2"})

  transition = %{
    transition_id: "urn:example:transition:audit-log-2",
    chain_id: "urn:example:chain:audit-log",
    effective_at: now,
    next_key_id: "audit-chain-key-2",
    next_public_key: next_public_key
  }

  {:ok, %{key_transition: _compact}} =
    BoundedAuthorityReportAdapter.V2.sign_key_transition(transition, current_key)

  BoundedAuthorityReportAdapter.V2.sign_key_transition(
    %{transition | next_public_key: "too short"},
    current_key
  )
  #=> {:error, :invalid_transition}
  ```
  """
  @doc since: "2.1.0"
  @spec sign_key_transition(
          Adapter.transition_input(),
          Adapter.key_handle(),
          Adapter.transition_opts() | keyword()
        ) ::
          {:ok, Adapter.transition_compact()} | {:error, Adapter.transition_sign_error()}
  def sign_key_transition(transition_input, key_handle, opts \\ %{}),
    do: Ed25519Signer.key_transition(transition_input, key_handle, opts, Protocol)
end

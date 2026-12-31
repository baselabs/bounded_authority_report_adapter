# Bounded Authority Report Adapter for Bounded Authority Protocol™

[![CI](https://github.com/baselabs/bounded_authority_report_adapter/actions/workflows/ci.yml/badge.svg)](https://github.com/baselabs/bounded_authority_report_adapter/actions/workflows/ci.yml)
[![Hex version](https://img.shields.io/hexpm/v/bounded_authority_report_adapter.svg)](https://hex.pm/packages/bounded_authority_report_adapter)
[![HexDocs](https://img.shields.io/badge/hex-docs-blue.svg)](https://hexdocs.pm/bounded_authority_report_adapter)
![REUSE status](https://api.reuse.software/badge/github.com/baselabs/bounded_authority_report_adapter)
[![License](https://img.shields.io/hexpm/l/bounded_authority_report_adapter.svg)](LICENSE)

Bounded Authority Report Adapter is an Elixir signer for developers whose agents and
services use the [Bounded Authority Protocol](https://hex.pm/packages/bounded_authority_protocol).
It signs grants, request proofs and the protocol's other objects, such as delegated grants,
budgets, file proofs and approvals, through caller-owned key handles.

## Why use the Report Adapter with the agents you already run

Keep your existing prompts, tools and transport. Give the adapter an opaque handle to your
key store, and let the receiving service verify each signed request.

| Concern | Signing in agent code | With the Report Adapter |
|---|---|---|
| Key access | Agent code can read keys that it loads from disk or its environment. | The handle sends signing requests to custody. Private bytes stay in the key store. |
| Grant limits | The receiver may be the first to reject an out-of-scope request. | The adapter checks the holder key, time window, operation and argument selectors before signing. |
| Key purpose | Agent code must enforce what each key version can sign. | The adapter checks the allowed purpose and exact bytes. The custodian repeats the purpose check. |
| Preflight | Each integration builds its own check. | The doctor checks the intended key handle and can run a live signing probe. |
| Same-machine calls | The integration defines its own token and challenge. | An explicit loopback profile requires a listener-issued challenge. The listener tracks its use. |

An agent with a grant to archive documents in one collection tries a different collection.
The adapter returns `:selector_mismatch` before it calls the key store to sign.

If your service already keeps keys in custody and enforces per-key purposes, the adapter
mainly supplies the protocol bytes and checks the result. The receiver verifies using the
protocol package and owns trust, replay protection, revocation and execution policy.

## Install

Add `{:bounded_authority_report_adapter, "~> 2.1"}` to `deps/0` in `mix.exs`, then
run `mix deps.get`.

## Sign one request

Run both blocks in one `iex -S mix` session. The development handle derives throwaway keys
in process. A production handle calls your custodian using an opaque key reference.

```elixir
defmodule MyApp.DevKey do
  @moduledoc "Development only: derives an Ed25519 key from its label. Never use in production."
  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.Custody

  @impl true
  def key_snapshot({kind, name} = reference),
    do: {:ok, {name, public_key_of(reference), purposes(kind), reference}}

  @impl true
  def sign(purpose, message, {kind, _name} = reference) do
    with true <- purpose in purposes(kind),
         {:ok, ^purpose} <- Custody.purpose(message) do
      {:ok, :crypto.sign(:eddsa, :none, message, [private_key(reference), :ed25519])}
    else
      _ -> {:error, :purpose_mismatch}
    end
  end

  defp purposes(:issuer), do: ~w(grant offline_grant budget_window budget_assertion)a
  defp purposes(:holder), do: ~w(holder_proof loopback_proof artifact_proof delegated_grant
    permission_answer_proof chain_anchor key_transition content_assertion diagnostic_probe)a
  defp purposes(:host), do: ~w(signed_response enforcement_acknowledgment federation_envelope)a
  defp purposes(:reviewer), do: [:action_approval]

  defp private_key({kind, name}),
    do: :crypto.hash(:sha256, "development only: " <> Atom.to_string(kind) <> ":" <> name)

  defp public_key_of(reference) do
    {public_key, _private_key} = :crypto.generate_key(:eddsa, :ed25519, private_key(reference))
    public_key
  end
end
```

Sign an issuer grant for one operation, then use the holder key to sign one exact request.

```elixir
alias BoundedAuthorityProtocol.V1

issuer = {MyApp.DevKey, {:issuer, "issuer-key-1"}}
holder = {MyApp.DevKey, {:holder, "holder-key-1"}}
now = System.system_time(:second)

{:ok, {_, holder_public, _, _}} = MyApp.DevKey.key_snapshot({:holder, "holder-key-1"})
{:ok, holder_thumbprint} = BoundedAuthorityReportAdapter.public_key_thumbprint(holder_public)

{:ok, %{grant: grant}} =
  BoundedAuthorityReportAdapter.sign_grant(
    %{
      issuer: "https://issuer.example",
      grant_id: "urn:example:grant:archive-1",
      audiences: ["https://records.example"],
      issued_at: now,
      not_before: now,
      expires_at: now + 3600,
      holder_thumbprint: holder_thumbprint,
      operations: [%V1.Operation{name: "archive_document", selectors: [:all]}]
    },
    issuer
  )

# Decode the request bytes to the protocol's tagged arguments.
raw_body = ~s({"document":"minutes-2026-10-01.pdf"})
{:ok, cast_arguments} = V1.Json.decode(raw_body)

{:ok, %{grant: grant, proof: proof}} =
  BoundedAuthorityReportAdapter.sign_report(
    %{
      grant_compact: grant,
      operation: "archive_document",
      method: "POST",
      target_uri: "https://records.example/archive",
      invocation_id: "7d3f1c2e-8a4b-4c5d-9e6f-0a1b2c3d4e5f",
      cast_arguments: cast_arguments,
      nonce: "nonce-archive-1"
    },
    holder
  )

{is_binary(grant), is_binary(proof)}
#=> {true, true}
```

## Documentation

- Tutorials. [Sign and verify your first request](documentation/tutorials/getting-started.md)
  or run a [Livebook walkthrough](documentation/tutorials/notebooks.md).
- Topics. [Signing and authority boundaries](documentation/topics/concepts/signing-boundary.md),
  [key custody](documentation/topics/concepts/key-custody.md) and
  [holder requests](documentation/topics/concepts/holder-requests.md).
- How-to. [Offline use, delegation and budgets](documentation/how-to/offline-delegation-and-budgets.md),
  [files, queries and responses](documentation/how-to/files-queries-and-responses.md),
  [Agent Client Protocol sessions](documentation/how-to/sign-agent-client-protocol.md),
  [integrate a receiver](documentation/how-to/framework-integration.md), [preflight custody](documentation/how-to/operations.md#deploy-and-preflight)
  or [upgrade the package](documentation/how-to/upgrading.md).
- Reference. [Elixir API](https://hexdocs.pm/bounded_authority_report_adapter/BoundedAuthorityReportAdapter.html),
  [signing errors](documentation/topics/reference/errors.md) and [usage rules](usage-rules.md).

See [Compatibility](documentation/topics/reference/compatibility.md) for supported releases and runtime requirements.

## License

Apache-2.0, maintained by BaseLabs Holdings LLC. See [LICENSE](LICENSE), [NOTICE](NOTICE),
and [IPR.md](IPR.md) for contributions and use of the name.

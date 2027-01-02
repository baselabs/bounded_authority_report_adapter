# Getting started

This tutorial is for Elixir developers integrating an issuer, holder, or verifier. Sign a
grant and a holder proof, verify the pair, and preflight a production key handle. Run the
Elixir blocks after installation in order in one `iex -S mix` session.

## Install

```elixir
{:bounded_authority_report_adapter, "~> 2.2"}
```

Add that line to `deps/0` in `mix.exs` and run `mix deps.get`. See
[Compatibility](../topics/reference/compatibility.md) for supported toolchains.

To scaffold a key-handle module, add [Igniter](../topics/reference/compatibility.md)
to your development dependencies with `only: [:dev, :test]` and run

```sh
mix bounded_authority_report_adapter.install --module MyApp.HolderKey
```

The generated module compiles, and every callback raises until you wire it to your key
store, so it cannot sign anything by accident.

## How the adapter signs

Keep private keys behind callbacks and out of handle terms. You pass a `{module, term}` key handle: the module
implements the `BoundedAuthorityReportAdapter` behavior, and the term is a key reference
only that module understands. The adapter asks the handle for its public key, asks it to
sign the exact bytes the protocol package produced, checks the signature against that
public key, and assembles the compact form.

Holders use it to sign proofs. Issuers can use it to sign grants and budgets. Services and agent
hosts can use it to sign responses and session statements. The
[signing boundary](../topics/concepts/signing-boundary.md#what-the-adapter-signs) lists every object.

Verifying is the protocol package's job (`BoundedAuthorityProtocol.V1.check_envelope/2` and the other
verify functions). This adapter is not a general credential verifier. It checks its own signatures
and can verify an optional Ed25519 role attestation.

## 1. A development key handle

This development handle implements both custody callbacks. It derives each Ed25519 key from its name
in process, which is acceptable only for development. The repository's own test-only
handles live under `test/support/` and are not shipped in the package.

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

Every entry point resolves one immutable version with `key_snapshot/1` and offers its
purpose and exact message to `sign/3`. See the [purpose table](../topics/concepts/key-custody.md#signing-purposes).

## 2. The issuer signs a grant

In production your authority service issues grants and the holder receives one out of
band. Here the same session plays the issuer. The grant names the holder's key by its
RFC 7638 thumbprint and lists the operations that key may perform.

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
      grant_id: "urn:example:grant:rooms-1",
      audiences: ["https://calendar.example"],
      issued_at: now,
      not_before: now,
      expires_at: now + 3600,
      holder_thumbprint: holder_thumbprint,
      operations: [%V1.Operation{name: "book_room", selectors: [:all]}]
    },
    issuer
  )
```

The holder key's version does not allow the `:grant` purpose, so it cannot sign a grant:

```elixir
BoundedAuthorityReportAdapter.sign_grant(%{}, holder)
#=> {:error, :invalid_key_handle}
```

## 3. The holder signs a proof

`cast_arguments` is the request body in the protocol's tagged form. Decode it from the raw
bytes you send, with `BoundedAuthorityProtocol.V1.Json.decode/2`; the verifier decodes the
same raw bytes it receives, so both sides agree by construction.

```elixir
raw_body = ~s({"room":"harbor-3","start":"2026-11-02T09:00:00Z","minutes":45})
{:ok, cast_arguments} = V1.Json.decode(raw_body)

report = %{
  grant_compact: grant,
  operation: "book_room",
  method: "POST",
  target_uri: "https://calendar.example/bookings",
  invocation_id: "2f6c9d1a-3b4e-4f5a-8b6c-7d8e9f0a1b2c",
  cast_arguments: cast_arguments,
  nonce: "nonce-booking-1"
}

{:ok, %{grant: grant, proof: proof}} = BoundedAuthorityReportAdapter.sign_report(report, holder)
```

Use the holder key named in the grant. The proof's issue time must be at or after
the grant's `nbf` and before its `exp`. The default issue time is the current Unix
time. The grant must name the operation, and the arguments must satisfy its selectors.
The signer returns `:holder_key_mismatch`, `:grant_window_mismatch`,
`:operation_mismatch` or `:selector_mismatch` before calling custody to sign.

The grant comes back unchanged; the proof is new. The adapter verifies the proof's
signature against the holder's public key before returning it, so a handle that signs
with a different key than it reports gets `{:error, :signing_failed}`, never a bad proof.

## 4. The verifier checks the envelope

The verifier depends only on the protocol package. It rebuilds the request it expects and
checks the grant and proof together against the issuer's public key.

```elixir
{:ok, {_, issuer_public_key, _, _}} = MyApp.DevKey.key_snapshot({:issuer, "issuer-key-1"})

expected = %V1.ExpectedRequest{
  trusted_issuer: %V1.TrustedIssuer{key_id: "issuer-key-1", public_key: issuer_public_key},
  issuer: "https://issuer.example",
  audience: "https://calendar.example",
  method: "POST",
  target_uri: "https://calendar.example/bookings",
  invocation_id: report.invocation_id,
  operation: "book_room",
  cast_arguments: cast_arguments,
  evaluation_time: now,
  clock_skew: 60,
  proof_max_age: 300,
  nonce: {:required, "nonce-booking-1"},
  bounds: V1.Bounds.maximum()
}

{:ok, facts} = V1.check_envelope(%V1.Credentials{grant: grant, proof: proof}, expected)
facts.operation
#=> "book_room"
```

Any difference between the request and what the verifier expects is a rejection:

```elixir
credentials = %V1.Credentials{grant: grant, proof: proof}
V1.check_envelope(credentials, %{expected | nonce: {:required, "nonce-booking-2"}})
#=> {:error, :invalid}
```

A verifier's `{:error, :invalid}` can come from an expected-request field that differs
(time, nonce, audience, body or invocation id) or from the grant itself (issuer key,
validity window or holder thumbprint). The adapter passes through the grant's bytes.
Its signing errors are listed in [Errors](../topics/reference/errors.md).

## The invocation id

`invocation_id` is yours to supply, and the protocol requires a canonical lowercase,
dashed UUID with valid version and variant digits. Two consequences:

- A malformed id (uppercase, no dashes, wrong version digit) signs nothing:
  `sign_report/3` returns `{:error, {:producer_error, :invalid}}`. Generate ids with
  `Ecto.UUID.generate/0` or another UUID v4 generator.
- The proof binds it. The same grant and key with a different invocation id is a
  different request, so a signed envelope cannot be reused for a retry under a new id.

## The path to a production handle

Implement `key_snapshot/1` against your provider's versioned key registry. Return the
key id, public key, allowed purposes and immutable reference from one read. In
`sign/3`, check the requested purpose and the classification of the exact bytes before
asking the HSM or KMS to use that reference. Keep private bytes in custody.

Grant signing requires `:grant`. Keep those keys in issuer custody and use the
optional Ed25519 role attestation when your issuer policy requires independent evidence.

Save the example `MyApp.DevKey` module to `lib/my_app/dev_key.ex` in your Mix project before
running the doctor. The command starts a separate VM and needs the module on its code path.

```sh
mix bounded_authority_report_adapter.doctor --handle MyApp.DevKey \
  --ref '{:holder, "holder-key-1"}' --major 1 --live
```

With `:diagnostic_probe` enabled, the doctor signs and verifies its fixed probe and checks
that custody refuses the same bytes under a real signing purpose.
Use `--major 2` when the key signs contract-major-2 objects. For an ES256 (P-256) handle, use
`--major 3` and see [Key custody](../topics/concepts/key-custody.md).

## Host admission before effects

The successful verification above is deliberately `authorization: :not_evaluated`.
Authenticate and bind the holder, apply host policy, consult current revocation, then
atomically reserve nonce and invocation identities in a durable execution record before
any effect. The [framework guide](../how-to/framework-integration.md) gives the complete handoff.

## Where to next

Read [holder requests](../topics/concepts/holder-requests.md), [grants and roles](../topics/concepts/grants-and-roles.md),
[key custody](../topics/concepts/key-custody.md), [anchors and rotation](../how-to/anchors-and-rotation.md),
[content assertions](../topics/concepts/content-assertions.md) and [local loopback](../how-to/local-loopback.md).

For more objects, see [offline use, delegation and budgets](../how-to/offline-delegation-and-budgets.md),
[files, queries and responses](../how-to/files-queries-and-responses.md) and
[Agent Client Protocol sessions](../how-to/sign-agent-client-protocol.md).

Then use [framework integration](../how-to/framework-integration.md), [security](../topics/concepts/security.md),
[operations](../how-to/operations.md), [telemetry](../topics/reference/telemetry.md), [errors](../topics/reference/errors.md),
[recipes](../how-to/recipes.md), [testing](../how-to/testing.md), and [upgrading](../how-to/upgrading.md).
[FAQ](../topics/reference/faq.md), [glossary](../topics/reference/glossary.md) and [cheatsheet](../topics/reference/cheatsheet.md) are quick references.

Run the [Livebook walkthroughs](notebooks.md) for independent examples of each signing surface.

The [tested example app](https://github.com/baselabs/bounded_authority_report_adapter/tree/master/examples/edge_agent)
runs the cryptographic transport loop over HTTP. It is not a production authorization or
revocation service.

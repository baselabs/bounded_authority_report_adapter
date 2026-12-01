# Getting started

This guide signs a grant, signs a proof over it, and verifies the pair, then shows what
changes for a production key handle. Every Elixir block after the install line runs as
written, in order, in one `iex -S mix` session of a project that depends on this package;
the test suite runs them the same way.

## Install

```elixir
{:bounded_authority_report_adapter, "~> 1.5"}
```

Add that line to `deps/0` in `mix.exs` and run `mix deps.get`. The package supports Elixir
1.18, 1.19 and 1.20 on Erlang/OTP 27 through 29; OTP 25 and 26 are not supported because
the protocol package decodes JSON through OTP 27's `:json` module.

To scaffold a starter key-handle module, add `{:igniter, "~> 0.8", only: [:dev, :test]}`
to your dependencies and run:

```sh
mix bounded_authority_report_adapter.install --module MyApp.HolderKey
```

The generated module compiles, and every callback raises until you wire it to your key
store, so it cannot sign anything by accident.

## The shape of the thing

Keep private keys behind callbacks and out of handle terms. You pass a `{module, term}` key handle: the module
implements the `BoundedAuthorityReportAdapter` behavior, and the term is a key reference
only that module understands. The adapter asks the handle for its public key, asks it to
sign the exact bytes the protocol package produced, checks the signature against that
public key, and assembles the compact form.

Holders use it to sign proofs. Issuers can use it to sign grants. Any key holder can use it
to sign boundary anchors, key transitions and content assertions. Verifying is the protocol
package's job (`BoundedAuthorityProtocol.V1.check_envelope/2` and the other verify
functions); this adapter is not a general credential verifier. It self-verifies its signatures and
can verify an optional Ed25519 role attestation.

## 1. A development key handle

This development handle implements all five callbacks. It derives each Ed25519 key from its name
in process, which is acceptable only for development. The repository's own test-only
handles live under `test/support/` and are not shipped in the package.

```elixir
defmodule MyApp.DevKey do
  @moduledoc "Development only: derives an Ed25519 key from its name. Never use in production."
  @behaviour BoundedAuthorityReportAdapter

  # The handle term is {role, name}. The role matters only to sign_grant/3.
  @impl true
  def sign(message, {_role, name}),
    do: {:ok, :crypto.sign(:eddsa, :none, message, [private_key(name), :ed25519])}

  @impl true
  def public_key({_role, name}), do: {:ok, public_key_of(name)}

  # The raw RFC 7638 thumbprint: the value a grant's holder_thumbprint carries.
  @impl true
  def thumbprint({_role, name}),
    do: BoundedAuthorityReportAdapter.public_key_thumbprint(public_key_of(name))

  # Key id and public key in one call, so a rotating key store cannot split them.
  @impl true
  def key_identity({_role, name}), do: {:ok, {name, public_key_of(name)}}

  @impl true
  def key_snapshot({_role, name} = version), do: {:ok, {name, public_key_of(name), version}}

  # Role, key id and public key in one call. sign_grant/3 requires the :issuer role.
  @impl true
  def signing_identity({role, name}), do: {:ok, {role, name, public_key_of(name)}}

  defp private_key(name), do: :crypto.hash(:sha256, "development only: " <> name)

  defp public_key_of(name) do
    {public_key, _private_key} = :crypto.generate_key(:eddsa, :ed25519, private_key(name))
    public_key
  end
end
```

Which callbacks each entry point calls:

| Entry point | Callbacks |
|---|---|
| `sign_report/3`, `sign_local_loopback_report/3` | `sign/2`, `public_key/1` |
| `sign_grant/3` | `sign/2`, `signing_identity/1` (must declare `:issuer`) |
| `sign_anchor/3`, `sign_key_transition/3`, `sign_content_assertion/3` | `sign/2`, `key_identity/1` |
| `sign_action_approval/3` | `sign/2`, `key_snapshot/1` |

`thumbprint/1` is required by the behavior but the adapter does not call it; it exists so
you can check your handle against a grant's holder binding. `key_identity/1`,
`signing_identity/1` and `key_snapshot/1` are optional callbacks that a proof-only handle
can omit.

## 2. The issuer signs a grant

In production your authority service issues grants and the holder receives one out of
band. Here the same session plays the issuer. The grant names the holder's key by its
RFC 7638 thumbprint and lists the operations that key may perform.

```elixir
alias BoundedAuthorityProtocol.V1

issuer = {MyApp.DevKey, {:issuer, "issuer-key-1"}}
holder = {MyApp.DevKey, {:holder, "holder-key-1"}}
now = System.system_time(:second)
{:ok, holder_thumbprint} = MyApp.DevKey.thumbprint({:holder, "holder-key-1"})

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

A handle that declares `:holder` cannot sign a grant:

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
time. The signer returns `:holder_key_mismatch` or `:grant_window_mismatch` before
calling custody to sign.


The grant comes back unchanged; the proof is new. The adapter verified the proof's
signature against the holder's public key before returning it, so a handle that signs
with a different key than it reports gets `{:error, :signing_failed}`, never a bad proof.

## 4. The verifier checks the envelope

The verifier depends only on the protocol package. It rebuilds the request it expects and
checks the grant and proof together against the issuer's public key.

```elixir
{:ok, issuer_public_key} = MyApp.DevKey.public_key({:issuer, "issuer-key-1"})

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
Its signing errors are listed in [Errors](errors.md).

## The invocation id

`invocation_id` is yours to supply, and the protocol requires a canonical lowercase,
dashed UUID with valid version and variant digits. Two consequences:

- A malformed id (uppercase, no dashes, wrong version digit) signs nothing:
  `sign_report/3` returns `{:error, {:producer_error, :invalid}}`. Generate ids with
  `Ecto.UUID.generate/0` or another UUID v4 generator.
- The proof binds it. The same grant and key with a different invocation id is a
  different request, so a signed envelope cannot be reused for a retry under a new id.

## The path to a production handle

Replace `MyApp.DevKey` with a module whose `sign/2` calls your HSM or KMS and whose
`key_identity/1` and `signing_identity/1` return your key registry's real key id. The
adapter's contract does not change. Two rules:

- `public_key/1` and the identity callbacks must describe the same key `sign/2` uses. The
  adapter verifies every signature against the resolved public key, and a mismatch is
  `:signing_failed`.
- Never pass key bytes to the adapter. If your integration does, it is wrong
  ([Usage rules](../../usage-rules.md), rule 2).

For grants, `signing_identity/1` must return `{:issuer, key_id, public_key}`. The adapter
rejects any other declared role, but it cannot check that the declaration is true; keep
issuer keys in issuer custody, or require a role attestation
([Usage rules](../../usage-rules.md), rule 3).

Save the example `MyApp.DevKey` module to `lib/my_app/dev_key.ex` in your Mix project before
running the doctor. The command starts a separate VM and needs the module on its code path.

```sh
mix bounded_authority_report_adapter.doctor --handle MyApp.DevKey \
  --ref '{:holder, "holder-key-1"}' --major 1 --live
```

The live probe signs a synthetic message. Review its findings even when the command exits zero.
For an ES256 (P-256) handle, use `--major 3` and see [Key custody](key-custody.md).

## Host admission before effects

The successful verification above is deliberately `authorization: :not_evaluated`.
Authenticate and bind the holder, apply host policy, consult current revocation, then
atomically reserve nonce and invocation identities in a durable execution record before
any effect. The [framework guide](framework-integration.md) gives the complete handoff.

## Where to next

Read [holder requests](holder-requests.md), [grants and roles](grants-and-roles.md),
[key custody](key-custody.md), [anchors and rotation](anchors-and-rotation.md),
[content assertions](content-assertions.md) and [local loopback](local-loopback.md).
Then use [framework integration](framework-integration.md), [security](security.md),
[operations](operations.md), [telemetry](telemetry.md), [errors](errors.md),
[recipes](recipes.md), [testing](testing.md), and [upgrading](upgrading.md).
[FAQ](faq.md), [glossary](glossary.md) and [cheatsheet](cheatsheet.md) are quick references.

Run each journey independently in Livebook:

- [Holder request](../notebooks/holder-request.livemd)
- [Issuer grants](../notebooks/issuer-grants.livemd)
- [ES256 custody](../notebooks/es256-custody.livemd)
- [Anchors and rotation](../notebooks/anchors-and-rotation.livemd)
- [Content assertions](../notebooks/content-assertions.livemd)
- [Local loopback](../notebooks/local-loopback.livemd)
- [Production preflight](../notebooks/production-preflight.livemd)

The [tested example app](https://github.com/baselabs/bounded_authority_report_adapter/tree/master/examples/edge_agent)
runs the cryptographic transport loop over HTTP. It is not a production authorization or
revocation service.

# Grants, selectors, and issuer roles

Use this guide to sign issuer grants, constrain requests with selectors and check issuer
role attestations. Continue the [README signing example](../../../README.md#sign-one-request)
in the same IEx session.

## Operations and selectors

Requires: nothing beyond this package.

A grant names operations, and each operation can narrow the arguments it allows with
selectors over the request's `cast_arguments`. The issuer signs them;
`check_envelope/2` in the protocol module for the grant's major
enforces them at the verifier; the holder cannot widen them. The adapter also refuses to
sign a proof for arguments outside them, with `{:error, :selector_mismatch}`, before
calling custody. The verifier's check still decides.

| Selector | Major 1 (root module) | Major 2 (`V2`) | Major 3 (`V3`) |
|---|---|---|---|
| `:all`: any arguments | yes | yes | yes |
| `{:equals, path, value}`: the value at `path` equals `value` | yes | yes | yes |
| `{:one_of, path, values}`: it equals one of `values` | yes | yes | yes |
| `{:lte, path, bound}` / `{:gte, path, bound}`: inclusive numeric range | no | yes | yes |

A `path` is a list of object member names; values use the protocol's tagged form
(`{:string, s}`, `{:integer, n}`, `{:float, f}`, `{:boolean, b}`, `{:array, list}`,
`{:object, members}`). Write whole numbers as `{:integer, n}`: the grant producer refuses a float-tagged whole number such as `{:float, 2.0}` in any selector value
or range bound, and `sign_grant/3` returns `{:error, {:producer_error, :invalid}}`
([errors](../reference/errors.md#selector-values-and-erratum-6)).

A contract-major-1 grant for a stock-reservation service: any quantity, but only from the
north warehouse and only in boxes or crates.

```elixir
alias BoundedAuthorityProtocol.V1
alias BoundedAuthorityProtocol.V3

now = System.system_time(:second)
issuer = {MyApp.DevKey, {:issuer, "issuer-key-1"}}
holder = {MyApp.DevKey, {:holder, "holder-key-1"}}
{:ok, {_, holder_public, _, _}} = MyApp.DevKey.key_snapshot({:holder, "holder-key-1"})
{:ok, holder_thumbprint} = BoundedAuthorityReportAdapter.public_key_thumbprint(holder_public)
{:ok, {_, issuer_public_key, _, _}} = MyApp.DevKey.key_snapshot({:issuer, "issuer-key-1"})

reserve_stock = %V1.Operation{
  name: "reserve_stock",
  selectors: [
    {:equals, ["warehouse"], {:string, "north"}},
    {:one_of, ["unit"], [{:string, "box"}, {:string, "crate"}]}
  ]
}

{:ok, %{grant: stock_grant}} =
  BoundedAuthorityReportAdapter.sign_grant(
    %{
      issuer: "https://issuer.example",
      grant_id: "urn:example:grant:stock-1",
      audiences: ["https://inventory.example"],
      issued_at: now,
      not_before: now,
      expires_at: now + 3600,
      holder_thumbprint: holder_thumbprint,
      operations: [reserve_stock]
    },
    issuer
  )

# The holder signs a proof for each request body; the verifier checks it against the grant.
# The signer refuses a body outside the operation's selectors before custody signs.
reserve = fn surface, verifier, grant, holder, trusted_issuer, raw_body ->
  {:ok, cast_arguments} = V1.Json.decode(raw_body)
  invocation_id = "4b0a6c2e-1f3d-4e5a-9b7c-8d6e5f4a3b2c"
  nonce = "nonce-#{System.unique_integer([:positive])}"

  with {:ok, %{proof: proof}} <-
         surface.sign_report(
           %{
             grant_compact: grant,
             operation: "reserve_stock",
             method: "POST",
             target_uri: "https://inventory.example/reservations",
             invocation_id: invocation_id,
             cast_arguments: cast_arguments,
             nonce: nonce
           },
           holder,
           issued_at: now
         ) do
    verifier.check_envelope(
      %V1.Credentials{grant: grant, proof: proof},
      %V1.ExpectedRequest{
        trusted_issuer: trusted_issuer,
        issuer: "https://issuer.example",
        audience: "https://inventory.example",
        method: "POST",
        target_uri: "https://inventory.example/reservations",
        invocation_id: invocation_id,
        operation: "reserve_stock",
        cast_arguments: cast_arguments,
        evaluation_time: now,
        clock_skew: 60,
        proof_max_age: 300,
        nonce: {:required, nonce},
        bounds: V1.Bounds.maximum()
      }
    )
  end
end

trusted = %V1.TrustedIssuer{key_id: "issuer-key-1", public_key: issuer_public_key}
reserve_v1 = &reserve.(BoundedAuthorityReportAdapter, V1, stock_grant, holder, trusted, &1)

{
  match?({:ok, _facts}, reserve_v1.(~s({"warehouse":"north","unit":"box","quantity":12}))),
  reserve_v1.(~s({"warehouse":"south","unit":"box","quantity":12})),
  reserve_v1.(~s({"warehouse":"north","unit":"pallet","quantity":12}))
}
#=> {true, {:error, :selector_mismatch}, {:error, :selector_mismatch}}
```

Contract-majors 2 and 3 add inclusive ranges. This example uses major 3. For Ed25519 keys, use
`V2.Operation` with `BoundedAuthorityReportAdapter.V2` in the same way. Use the same development-only P-256 handle as
in the V3 API reference to run this example without a remote custodian. It uses real
local cryptography; never use these deterministically derived development keys in
production.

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
```

The same operation with a P-256 issuer and holder, capped at 1 to 50 units:

```elixir
{:ok, {_, ec_holder_public, _, _}} = MyApp.DevP256Key.key_snapshot({:holder, "recipe-ec-holder"})
{:ok, ec_holder_thumbprint} = BoundedAuthorityReportAdapter.public_key_thumbprint(ec_holder_public)
{:ok, {ec_issuer_key_id, ec_issuer_public_key, _, _}} = MyApp.DevP256Key.key_snapshot({:issuer, "recipe-ec-issuer"})

ec_issuer = {MyApp.DevP256Key, {:issuer, "recipe-ec-issuer"}}

ec_stock_input = %{
  issuer: "https://issuer.example",
  grant_id: "urn:example:grant:stock-2",
  audiences: ["https://inventory.example"],
  issued_at: now,
  not_before: now,
  expires_at: now + 3600,
  holder_thumbprint: ec_holder_thumbprint,
  operations: [
    %V3.Operation{
      name: "reserve_stock",
      selectors: [
        {:equals, ["warehouse"], {:string, "north"}},
        {:gte, ["quantity"], {:integer, 1}},
        {:lte, ["quantity"], {:integer, 50}}
      ]
    }
  ]
}

{:ok, %{grant: ec_stock_grant}} =
  BoundedAuthorityReportAdapter.V3.sign_grant(ec_stock_input, ec_issuer)

ec_trusted = %V1.TrustedIssuer{key_id: ec_issuer_key_id, public_key: ec_issuer_public_key}

reserve_v3 =
  &reserve.(
    BoundedAuthorityReportAdapter.V3,
    V3,
    ec_stock_grant,
    {MyApp.DevP256Key, {:holder, "recipe-ec-holder"}},
    ec_trusted,
    &1
  )

{
  match?({:ok, _facts}, reserve_v3.(~s({"warehouse":"north","quantity":50}))),
  reserve_v3.(~s({"warehouse":"north","quantity":51})),
  reserve_v3.(~s({"warehouse":"north","quantity":0}))
}
#=> {true, {:error, :selector_mismatch}, {:error, :selector_mismatch}}
```

## An attested issuer role

Requires: nothing beyond this package. The attestor is your authority service.

Ed25519 `sign_grant/3` requires the `:grant` purpose on the signing version. With the
`:role_attestation` option an independently trusted attestor must also attest the issuer role
for that key in a `bap-role-attestation/1` compact.
The adapter takes the subject from the handle's `key_snapshot/1`, never from the
option, and refuses an option with any key besides `:compact`, `:attestor` and `:now`.

The attestor side, here in process for the example (in production it runs in your
authority service, which holds the attestor key):

```elixir
alias BoundedAuthorityProtocol.RoleAttestation.V1, as: RoleAttestation

{attestor_public_key, attestor_private_key} = :crypto.generate_key(:eddsa, :ed25519)

{:ok, attestation_input} =
  RoleAttestation.attestation_signing_input(
    %RoleAttestation.RoleAttestation{
      attestor_key_id: "role-attestor-1",
      jti: "urn:example:attestation:issuer-key-1",
      key_id: "issuer-key-1",
      public_key: issuer_public_key,
      role: "issuer",
      nbf: now - 60,
      exp: now + 86_400
    },
    %{}
  )

attestation_signature =
  :crypto.sign(:eddsa, :none, attestation_input.message, [attestor_private_key, :ed25519])
{:ok, attestation} = RoleAttestation.assemble_compact(attestation_input, attestation_signature)
```

The issuer side: the grant is signed only when the attestation verifies against the
attestor key you trust and names this handle's key as the issuer.

```elixir
trusted_attestor = %V1.HistoricalPublicKey{
  key_id: "role-attestor-1",
  public_key: attestor_public_key,
  valid_from: now - 3600,
  valid_before: :unbounded
}

attested_grant = %{
  issuer: "https://issuer.example",
  grant_id: "urn:example:grant:stock-3",
  audiences: ["https://inventory.example"],
  issued_at: now,
  not_before: now,
  expires_at: now + 3600,
  holder_thumbprint: holder_thumbprint,
  operations: [reserve_stock]
}

role_attestation = [compact: attestation, attestor: trusted_attestor, now: now]

{:ok, %{grant: _grant}} =
  BoundedAuthorityReportAdapter.sign_grant(attested_grant, issuer,
    role_attestation: role_attestation
  )

{
  # Another issuer key, which the attestation does not name.
  BoundedAuthorityReportAdapter.sign_grant(
    attested_grant,
    {MyApp.DevKey, {:issuer, "issuer-key-2"}},
    role_attestation: role_attestation
  ),
  # The same attestation checked against a key that did not sign it.
  BoundedAuthorityReportAdapter.sign_grant(attested_grant, issuer,
    role_attestation: [
      compact: attestation,
      attestor: %{trusted_attestor | public_key: issuer_public_key},
      now: now
    ]
  ),
  # A misspelled :now is refused, not replaced by the current time.
  BoundedAuthorityReportAdapter.sign_grant(attested_grant, issuer,
    role_attestation: [compact: attestation, attestor: trusted_attestor, nwo: now]
  )
}
#=> {{:error, :invalid_role_attestation}, {:error, :invalid_role_attestation}, {:error, :invalid_role_attestation}}
```

`sign_offline_grant/3`, `sign_budget_assertion/3`, `sign_budget_window/3` and
`BoundedAuthorityReportAdapter.V2.sign_grant/3` accept the same option.

For a P-256 issuer, call `BoundedAuthorityReportAdapter.V3.sign_attested_grant/3`
with a `bap-role-attestation-es256/1` compact. The option has the same fields as the
Ed25519 form. The attestor key is also a P-256 key. `V3.sign_grant/3` refuses the
option with `{:error, :invalid_role_attestation}`.

In this example the authority service issues the attestation in process. The issuer
then uses that attestation to sign the P-256 stock grant from above.

```elixir
alias BoundedAuthorityProtocol.Es256
alias BoundedAuthorityProtocol.RoleAttestation.ES256.V1, as: ES256RoleAttestation

{ec_attestor_public, ec_attestor_private} = :crypto.generate_key(:ecdh, :prime256v1)

ec_attestor = %V1.HistoricalPublicKey{
  key_id: "p256-attestor-1",
  public_key: ec_attestor_public,
  valid_from: now - 300,
  valid_before: now + 7200
}

{:ok, ec_attestation_input} =
  ES256RoleAttestation.attestation_signing_input(
    %ES256RoleAttestation.RoleAttestation{
      attestor_key_id: ec_attestor.key_id,
      jti: "urn:example:attestation:recipe-ec-issuer",
      key_id: ec_issuer_key_id,
      public_key: ec_issuer_public_key,
      role: "issuer",
      nbf: now - 60,
      exp: now + 3600
    },
    %{}
  )

der = :crypto.sign(:ecdsa, :sha256, ec_attestation_input.message, [ec_attestor_private, :prime256v1])
{:ok, raw} = Es256.der_to_raw(der)
{:ok, low_s} = Es256.normalize_low_s(raw)
{:ok, ec_attestation} = ES256RoleAttestation.assemble_compact(ec_attestation_input, low_s)

{:ok, %{grant: ec_attested_grant}} =
  BoundedAuthorityReportAdapter.V3.sign_attested_grant(ec_stock_input, ec_issuer,
    role_attestation: [compact: ec_attestation, attestor: ec_attestor, now: now]
  )

is_binary(ec_attested_grant)
#=> true
```

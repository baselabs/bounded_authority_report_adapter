# Offline use, delegation and budgets

Use this guide to sign grants that a holder can use while the issuer is out of reach, pass part of
a grant to another holder, and state spending limits. It is for Elixir developers who write an
issuer or an agent that hands work to another agent.

Run the [README signing example](../../README.md#sign-one-request) first. The examples continue it in
the same IEx session.

| You want to | Sign with | Who signs | Custody purpose |
|---|---|---|---|
| Limit offline use of a grant | `sign_offline_grant/3` | Issuer | `:offline_grant` |
| Pass a smaller share of a grant to another holder | `sign_delegated_grant/3` | Parent holder | `:delegated_grant` |
| State a ceiling and the total spent under a grant | `sign_budget_assertion/3` | Issuer | `:budget_assertion` |
| Allot an amount to one service for one time window | `sign_budget_window/3` | Issuer | `:budget_window` |

These functions sign statements. They count nothing and store nothing. The host that relies on a
statement keeps the count, the total spent and the highest sequence number that it accepted.

## Sign an offline grant

A parts depot lets a field tablet order parts while it has no connection. The issuer allows three
orders of at most 50.00 USD each during the next eight hours.

```elixir
alias BoundedAuthorityProtocol.{BudgetAssertion, Delegation, OfflineGrant, V2}
alias BoundedAuthorityReportAdapter.V2, as: SignerV2

limits = %OfflineGrant.Limits{
  count: 3,
  value: 5_000,
  currency: "USD",
  window_end: now + 28_800,
  freshness: 3_600
}

grant_fields = %{
  issuer: "https://issuer.example",
  grant_id: "urn:example:grant:tablet",
  audiences: ["https://parts.example"],
  issued_at: now,
  not_before: now,
  expires_at: now + 86_400,
  holder_thumbprint: holder_thumbprint,
  operations: [%V2.Operation{name: "order_part", selectors: [:all]}]
}

{:ok, %{grant: offline_grant}} =
  BoundedAuthorityReportAdapter.sign_offline_grant(Map.put(grant_fields, :limits, limits), issuer)

# An ordinary contract-major-2 reader refuses it, so a service must choose to accept it.
V2.decode_grant(offline_grant, %{})
#=> {:error, :invalid}
```

`:value` is the largest amount for one use, in the smallest unit of the currency. `:freshness` is the
oldest withdrawal evidence, in seconds, that the accepting service can rely on.

The tablet signs a request under this grant with `BoundedAuthorityReportAdapter.V2.sign_report/3`:

```elixir
{:ok, order} = V1.Json.decode(~s({"amount":1900,"part":"valve-7"}))

order_report = %{
  grant_compact: offline_grant,
  operation: "order_part",
  method: "POST",
  target_uri: "https://parts.example/orders",
  invocation_id: "3a4b5c6d-7e8f-4a0b-9c1d-2e3f4a5b6c7d",
  cast_arguments: order,
  nonce: nil
}

{:ok, offline_envelope} = SignerV2.sign_report(order_report, holder, issued_at: now)

{:ok, {_, issuer_public_key, _, _}} = MyApp.DevKey.key_snapshot({:issuer, "issuer-key-1"})
trusted_issuer = %V1.TrustedIssuer{key_id: "issuer-key-1", public_key: issuer_public_key}

{:ok, offline_facts} =
  OfflineGrant.check_envelope(
    %V1.Credentials{grant: offline_envelope.grant, proof: offline_envelope.proof},
    %V1.ExpectedRequest{
      trusted_issuer: trusted_issuer,
      issuer: "https://issuer.example",
      audience: "https://parts.example",
      method: "POST",
      target_uri: "https://parts.example/orders",
      invocation_id: order_report.invocation_id,
      operation: "order_part",
      cast_arguments: order,
      evaluation_time: now,
      clock_skew: 0,
      proof_max_age: 300,
      nonce: :not_required,
      bounds: %{}
    }
  )

Enum.map(offline_facts.offline_path, &{&1.count, &1.value})
#=> [{3, 5000}]
```

The facts carry the limits. The accepting service compares the amount with the value limit and
reserves one use in durable storage before it acts.

## Pass part of a grant to another holder

The tablet lets a scanner make two of the three orders, at most 20.00 USD each. The tablet signs the
link, because it holds the parent grant.

```elixir
{:ok, {_, scanner_public, _, _}} = MyApp.DevKey.key_snapshot({:holder, "scanner-key-1"})
{:ok, scanner_thumbprint} = BoundedAuthorityReportAdapter.public_key_thumbprint(scanner_public)

link =
  Map.merge(grant_fields, %{
    parent_compact: offline_grant,
    grant_id: "urn:example:grant:scanner",
    expires_at: now + 3_600,
    holder_thumbprint: scanner_thumbprint,
    depth: 0,
    offline: %{limits | count: 2, value: 2_000, window_end: now + 3_600}
  })

{:ok, %{grant: scanner_grant}} =
  BoundedAuthorityReportAdapter.sign_delegated_grant(link, holder)

{:ok, scanner_link} = Delegation.decode_grant(scanner_grant, %{})
{scanner_link.depth, scanner_link.limits.count}
#=> {0, 2}
```

`:depth` is the number of further links that may follow. Use `offline: nil` when the next holder acts
only while the issuer is reachable.

The adapter signs one link and does not compare it with the parent. The receiver calls
`BoundedAuthorityProtocol.Delegation.check_envelope/4` with the whole chain. That check refuses a link
that is wider than its parent, signed by another key or withdrawn. It needs the issuer's signed
withdrawal list, which `sign_content_assertion/3` can sign. The
[delegation notebook](../tutorials/notebooks/offline-delegation-and-budgets.livemd) runs the whole
chain, including the list.

The scanner signs its requests with `BoundedAuthorityReportAdapter.V2.sign_report/3` and
`scanner_grant`.

## State a ceiling and the total spent

A budget assertion tells a service how much of a grant's budget is already spent. It names the exact
grant by its digest.

```elixir
{:ok, %{budget_assertion: budget}} =
  BoundedAuthorityReportAdapter.sign_budget_assertion(
    %{
      jti: "urn:example:budget:4",
      iss: "https://issuer.example",
      aud: "https://parts.example",
      grant_digest: :crypto.hash(:sha256, offline_grant),
      currency: "USD",
      cap: 15_000,
      spent: 14_200,
      seq: 4,
      window_start: now,
      window_end: now + 3_600,
      iat: now
    },
    issuer
  )

issuer_history = %V1.HistoricalPublicKey{
  key_id: "issuer-key-1",
  public_key: issuer_public_key,
  valid_from: now - 60,
  valid_before: :unbounded
}

expected_budget = %BudgetAssertion.Expected{
  root_keys: [issuer_history],
  issuer: "https://issuer.example",
  audience: "https://parts.example",
  min_seq: 4,
  now: now + 1,
  bounds: %{}
}

{:ok, budget_facts} = BudgetAssertion.verify(budget, offline_grant, expected_budget)

{
  BudgetAssertion.headroom(budget, budget_facts, 500),
  BudgetAssertion.headroom(budget, budget_facts, 1_900)
}
#=> {{:ok, 300}, {:error, :exceeded}}
```

The issuer keeps the ledger. Raise `:seq` with every assertion for the grant, so a service can refuse
an older total.

## Allot an amount to one service

A budget window is for an issuer that divides a budget among several services and keeps the total
private. Each service sees only its own allotment. See the example in
`BoundedAuthorityReportAdapter.sign_budget_window/3`.

## Require an attested issuer key

`sign_offline_grant/3`, `sign_budget_assertion/3` and `sign_budget_window/3` accept the same
`:role_attestation` option as `sign_grant/3`. With it, the adapter signs only when an attestor that you
trust has stated that this key holds the issuer role. See
[An attested issuer role](../topics/concepts/grants-and-roles.md#an-attested-issuer-role).

## What to handle

| Result | What to do |
|---|---|
| `:invalid_grant`, `:invalid_budget_assertion` or `:invalid_budget_window` | Fix a missing, unexpected or wrongly typed field or option. |
| `{:producer_error, :invalid}` | Fix a value that the protocol refuses, such as a window that ends after the grant. |
| `:invalid_key_handle` | Allow the purpose from the table above on this key version, or fix the handle. |

[Errors](../topics/reference/errors.md) lists every result. For the receiver's duties, see the
protocol's guides to
[offline grants](https://hexdocs.pm/bounded_authority_protocol/offline-grant.html),
[delegation](https://hexdocs.pm/bounded_authority_protocol/delegation.html) and
[budgets](https://hexdocs.pm/bounded_authority_protocol/budget-assertion.html).

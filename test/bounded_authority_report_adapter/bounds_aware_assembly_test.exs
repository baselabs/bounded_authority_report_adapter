defmodule BoundedAuthorityReportAdapter.BoundsAwareAssemblyTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.AcpFixtures
  alias BoundedAuthorityReportAdapter.AcpTestHandle
  alias BoundedAuthorityReportAdapter.GrantSiblingFixtures
  alias BoundedAuthorityReportAdapter.Keys.RawKey
  alias BoundedAuthorityReportAdapter.TestKeys

  @now 1_750_000_000
  @operation "report_external_materialization"

  test "every signing path rejects a compact ceiling below its produced artifact" do
    for {kind, sign} <- signing_cases() do
      assert {:ok, compact} = sign.(%{}), inspect(kind)

      assert {:error, {:producer_error, :invalid}} =
               sign.(%{compact_bytes: byte_size(compact) - 1}),
             inspect(kind)
    end
  end

  test "every grant, budget, response and query signer applies the caller's compact ceiling" do
    c = AcpFixtures.new(&start_supervised!/1)
    child = GrantSiblingFixtures.delegated(c, &start_supervised!/1)

    for {field, sign} <- profile_cases(c, child) do
      assert {:ok, signed} = sign.(%{}), inspect(field)
      size = signed |> Map.fetch!(field) |> byte_size()

      assert {:ok, _} = sign.(%{compact_bytes: size}), inspect(field)

      assert {:error, {:producer_error, :invalid}} = sign.(%{compact_bytes: size - 1}),
             inspect(field)
    end
  end

  defp profile_cases(c, child) do
    issuer = {AcpTestHandle, c.issuer}
    holder = {AcpTestHandle, c.holder}
    offline = Map.put(c.grant_input, :limits, GrantSiblingFixtures.limits())
    digest = :crypto.hash(:sha256, c.grant)

    assertion = %{
      jti: "urn:example:budget:ceiling",
      iss: c.grant_input.issuer,
      aud: hd(c.grant_input.audiences),
      grant_digest: digest,
      currency: "USD",
      cap: 100,
      spent: 25,
      seq: 1,
      window_start: 130,
      window_end: 180,
      iat: 140
    }

    window = %{
      jti: "urn:example:budget-window:ceiling",
      iss: c.grant_input.issuer,
      aud: hd(c.grant_input.audiences),
      budget: "urn:example:budget:ceiling",
      unit: "USD",
      grant_digest: digest,
      allot: 100,
      seq: 1,
      window_start: 100,
      window_end: 200,
      iat: 100,
      nbf: 100,
      exp: 200
    }

    response = %{
      iss: c.grant_input.issuer,
      aud: hd(c.grant_input.audiences),
      iat: 150,
      status: 200,
      request_digest: :crypto.hash(:sha256, "request"),
      content: "ok",
      context_digest: :crypto.hash(:sha256, "context"),
      provenance: ["example"]
    }

    query = %{
      grant_compact: c.grant,
      invocation_id: AcpFixtures.invocation(),
      operation: "record",
      query: AcpFixtures.query()
    }

    [
      {:grant, &Adapter.sign_offline_grant(offline, issuer, bounds: &1)},
      {:grant, &Adapter.sign_delegated_grant(child.input, holder, bounds: &1)},
      {:budget_assertion, &Adapter.sign_budget_assertion(assertion, issuer, bounds: &1)},
      {:budget_window, &Adapter.sign_budget_window(window, issuer, bounds: &1)},
      {:signed_response, &Adapter.sign_signed_response(response, issuer, bounds: &1)},
      {:proof,
       &Adapter.sign_query_projection(query, holder,
         bounds: &1,
         issued_at: 150,
         proof_id: "urn:example:proof:ceiling"
       )}
    ]
  end

  defp signing_cases do
    [
      {:proof, &sign_proof/1},
      {:boundary_anchor, &sign_anchor/1},
      {:grant, &sign_grant/1},
      {:key_transition, &sign_key_transition/1},
      {:local_loopback_http_proof, &sign_local_loopback/1}
    ]
  end

  defp sign_local_loopback(bounds) do
    {holder_public_key, _holder_private_key} = TestKeys.holder_keypair()

    {grant_compact, _issuer_public_key} =
      TestKeys.issuer_signed_grant_compact(
        TestKeys.holder_thumbprint_raw(holder_public_key),
        issued_at: @now - 100,
        not_before: @now - 100,
        expires_at: @now + 3_600
      )

    report = %{
      grant_compact: grant_compact,
      operation: @operation,
      method: "POST",
      target_uri: "http://127.0.0.1:4000/invoke",
      invocation_id: "123e4567-e89b-42d3-a456-426614174000",
      cast_arguments: {:object, [{"record", {:string, "example"}}]},
      nonce: "bounds-aware-loopback"
    }

    case BoundedAuthorityReportAdapter.sign_local_loopback_report(report, holder_handle(), %{
           bounds: bounds,
           issued_at: @now - 50,
           proof_id: "urn:example:proof:bounds-aware-loopback"
         }) do
      {:ok, %{proof: compact}} -> {:ok, compact}
      error -> error
    end
  end

  defp sign_proof(bounds) do
    {holder_public_key, _holder_private_key} = TestKeys.holder_keypair()

    {grant_compact, _issuer_public_key} =
      TestKeys.issuer_signed_grant_compact(
        TestKeys.holder_thumbprint_raw(holder_public_key),
        issued_at: @now - 100,
        not_before: @now - 100,
        expires_at: @now + 3_600
      )

    report = %{
      grant_compact: grant_compact,
      operation: @operation,
      method: "POST",
      target_uri: "https://api.example.test/invoke",
      invocation_id: "123e4567-e89b-42d3-a456-426614174000",
      cast_arguments: {:object, [{"record", {:string, "example"}}]},
      nonce: "bounds-aware"
    }

    case BoundedAuthorityReportAdapter.sign_report(report, holder_handle(), %{
           bounds: bounds,
           issued_at: @now - 50,
           proof_id: "urn:example:proof:bounds-aware"
         }) do
      {:ok, %{proof: compact}} -> {:ok, compact}
      error -> error
    end
  end

  defp sign_anchor(bounds) do
    input = %{
      anchor_id: "urn:example:anchor:bounds-aware",
      chain_id: "urn:example:chain:bounds-aware",
      sequence: 1,
      chain_hash: :crypto.hash(:sha256, "bounds-aware-anchor")
    }

    case BoundedAuthorityReportAdapter.sign_anchor(input, holder_handle(), %{
           bounds: bounds,
           anchored_at: @now
         }) do
      {:ok, %{anchor: compact}} -> {:ok, compact}
      error -> error
    end
  end

  defp sign_grant(bounds) do
    {holder_public_key, _holder_private_key} = TestKeys.holder_keypair()

    input = %{
      issuer: "https://issuer.example.test",
      grant_id: "urn:example:grant:bounds-aware",
      audiences: ["https://verifier.example.test"],
      issued_at: @now - 100,
      not_before: @now - 100,
      expires_at: @now + 3_600,
      holder_thumbprint: TestKeys.holder_thumbprint_raw(holder_public_key),
      operations: [%V1.Operation{name: @operation, selectors: [:all]}]
    }

    case BoundedAuthorityReportAdapter.sign_grant(input, issuer_handle(), %{bounds: bounds}) do
      {:ok, %{grant: compact}} -> {:ok, compact}
      error -> error
    end
  end

  defp sign_key_transition(bounds) do
    {next_public_key, _next_private_key} =
      :crypto.generate_key(:eddsa, :ed25519, <<3::unsigned-integer-size(256)>>)

    input = %{
      transition_id: "urn:example:transition:bounds-aware",
      chain_id: "urn:example:chain:bounds-aware",
      effective_at: @now,
      next_key_id: "next-key-bounds-aware",
      next_public_key: next_public_key
    }

    case BoundedAuthorityReportAdapter.sign_key_transition(input, holder_handle(), %{
           bounds: bounds
         }) do
      {:ok, %{key_transition: compact}} -> {:ok, compact}
      error -> error
    end
  end

  defp holder_handle, do: {RawKey, TestKeys.holder_keypair()}
  defp issuer_handle, do: {GrantIssuerHandle, TestKeys.issuer_keypair()}
end

defmodule BoundedAuthorityReportAdapter.TelemetryTest do
  @moduledoc """
  The telemetry surface suite: the closed event pair, the value-free metadata
  invariant (exact-key assertions + the shape validator's refusal), the
  full class × object coverage driven through the REAL signing entry points,
  and the documentation/topics/reference/telemetry.md table parity.

  A value-carrying key in the emitter's metadata makes the validator refuse the emission,
  so the stop event disappears. The exact-key assertions on real emissions and the refusal
  tests below cover that.
  """

  # async: false: the capture handler observes EVERY emission in the VM, so
  # concurrent suites' sign calls would land in the capture (indistinguishable
  # by design: the surface is value-free). Serializing the module scopes the
  # capture to this suite's own calls.
  use ExUnit.Case, async: false

  doctest BoundedAuthorityReportAdapter.Telemetry

  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityReportAdapter.Keys.RawKey
  alias BoundedAuthorityReportAdapter.Telemetry
  alias BoundedAuthorityReportAdapter.TestKeys

  @prefix [:bounded_authority_report_adapter, :sign]
  @now 1_750_000_000
  @cast_arguments {:object, [{"record", {:object, [{"region", {:string, "us-east"}}]}}]}
  @operation "report_external_materialization"

  # --- capture handler ---------------------------------------------------------

  defp capture_events(fun) do
    handler_id = "telemetry-test-#{System.unique_integer([:positive])}"
    me = self()

    :ok =
      :telemetry.attach_many(
        handler_id,
        [@prefix ++ [:start], @prefix ++ [:stop]],
        fn event, measurements, metadata, _config ->
          send(me, {:telemetry_event, event, measurements, metadata})
        end,
        nil
      )

    try do
      result = fun.()
      {result, drain_events([])}
    after
      :telemetry.detach(handler_id)
    end
  end

  # Handlers run inline in the calling process, so every emission is already in
  # the mailbox when fun.() returns; the small timeout only bounds the drain.
  defp drain_events(acc) do
    receive do
      {:telemetry_event, event, measurements, metadata} ->
        drain_events([{event, measurements, metadata} | acc])
    after
      20 ->
        Enum.reverse(acc)
    end
  end

  # --- fixtures (the four suites' happy-path shapes) ---------------------------

  defp build_report do
    {holder_pub, _} = TestKeys.holder_keypair()
    thumb = TestKeys.holder_thumbprint_raw(holder_pub)

    {grant_compact, _} =
      TestKeys.issuer_signed_grant_compact(thumb,
        issued_at: @now - 100,
        not_before: @now - 100,
        expires_at: @now + 3600
      )

    %{
      grant_compact: grant_compact,
      operation: @operation,
      method: "POST",
      target_uri: "https://api.example.test/invoke",
      invocation_id: "123e4567-e89b-42d3-a456-426614174000",
      cast_arguments: @cast_arguments,
      nonce: "challenge-001"
    }
  end

  # The local-loopback variant of the report: a canonical literal-loopback
  # target and a REQUIRED nonce (the profile's admission is BAP's).
  defp build_local_loopback_report do
    %{build_report() | target_uri: "http://127.0.0.1:4000/invoke", nonce: "challenge-001"}
  end

  defp holder_handle, do: {RawKey, TestKeys.holder_keypair()}

  defp anchor_input do
    %{
      anchor_id: "urn:example:anchor:telemetry-001",
      chain_id: "urn:example:chain:test",
      sequence: 1,
      chain_hash: :crypto.hash(:sha256, "test-chain")
    }
  end

  defp grant_input do
    {holder_pub, _} = TestKeys.holder_keypair()

    %{
      issuer: "https://issuer.example.test",
      grant_id: "urn:example:grant:telemetry-001",
      audiences: ["https://verifier.example.test"],
      issued_at: @now - 100,
      not_before: @now - 100,
      expires_at: @now + 3600,
      holder_thumbprint: TestKeys.holder_thumbprint_raw(holder_pub),
      operations: [%V1.Operation{name: @operation, selectors: [:all]}]
    }
  end

  defp issuer_handle, do: {GrantIssuerHandle, TestKeys.issuer_keypair()}

  defp transition_input do
    {_next_pub, _} = :crypto.generate_key(:eddsa, :ed25519, <<3::256>>)
    next_pub = elem(:crypto.generate_key(:eddsa, :ed25519, <<3::256>>), 0)

    %{
      transition_id: "urn:test:transition:telemetry-001",
      chain_id: "urn:test:chain:1",
      effective_at: @now,
      next_key_id: "next-key-2026-08",
      next_public_key: next_pub
    }
  end

  # --- the happy path: exact closed shapes --------------------------------------

  test "sign_report emits start + stop with :ok and exactly the closed metadata" do
    {result, events} =
      capture_events(fn ->
        BoundedAuthorityReportAdapter.sign_report(build_report(), holder_handle(), %{
          issued_at: @now - 50
        })
      end)

    assert {:ok, _} = result

    assert [
             {@prefix ++ [:start], start_measurements, start_metadata},
             {@prefix ++ [:stop], stop_measurements, stop_metadata}
           ] = events

    assert start_measurements == %{count: 1}
    # EXACT key sets: the value-free invariant is an exact-shape property.
    assert Map.keys(start_metadata) == [:object]
    assert start_metadata.object == :report

    assert Map.keys(stop_measurements) == [:duration]
    assert is_integer(stop_measurements.duration) and stop_measurements.duration >= 0
    assert Map.keys(stop_metadata) |> Enum.sort() == [:object, :result_class]
    assert stop_metadata.object == :report
    assert stop_metadata.result_class == :ok
  end

  # --- every failure class is emitted through the real entry point --------------

  @failure_drivers [
    {:invalid_input, :empty_report, {:error, :invalid_report}},
    {:invalid_key_handle, :not_a_tuple, {:error, :invalid_key_handle}},
    {:signing_failed, :wrong_key, {:error, :signing_failed}},
    {:producer_error, :raw_map_cast_arguments, {:error, {:producer_error, :invalid}}}
  ]

  for {class, driver, expected_return} <- @failure_drivers do
    test "sign_report failure class #{class} is emitted, value-free" do
      {report, handle} = failure_driver(unquote(driver))

      {result, events} =
        capture_events(fn ->
          BoundedAuthorityReportAdapter.sign_report(report, handle, %{issued_at: @now - 50})
        end)

      # The return is EXACTLY the pre-telemetry contract: the emission never
      # alters the signing result.
      assert result == unquote(Macro.escape(expected_return))

      {_stop, _stop_m, stop_md} = List.last(events)

      assert stop_md.object == :report
      assert stop_md.result_class == unquote(class)
      assert Map.keys(stop_md) |> Enum.sort() == [:object, :result_class]
    end
  end

  defp failure_driver(:empty_report), do: {%{}, holder_handle()}
  defp failure_driver(:not_a_tuple), do: {build_report(), :not_a_tuple}

  defp failure_driver(:wrong_key),
    do: {build_report(), {WrongKeyHandle, TestKeys.holder_keypair()}}

  defp failure_driver(:raw_map_cast_arguments),
    do: {%{build_report() | cast_arguments: %{"record" => 1}}, holder_handle()}

  # --- every object emits --------------------------------------------------------

  test "every entry point emits its object atom" do
    objects_with_calls = [
      {:report,
       fn ->
         BoundedAuthorityReportAdapter.sign_report(build_report(), holder_handle(), %{
           issued_at: @now - 50
         })
       end},
      {:anchor,
       fn ->
         BoundedAuthorityReportAdapter.sign_anchor(anchor_input(), holder_handle(), %{
           anchored_at: @now
         })
       end},
      {:grant,
       fn -> BoundedAuthorityReportAdapter.sign_grant(grant_input(), issuer_handle(), %{}) end},
      {:key_transition,
       fn ->
         BoundedAuthorityReportAdapter.sign_key_transition(
           transition_input(),
           holder_handle(),
           %{}
         )
       end},
      {:local_loopback_report,
       fn ->
         BoundedAuthorityReportAdapter.sign_local_loopback_report(
           build_local_loopback_report(),
           holder_handle(),
           %{issued_at: @now - 50}
         )
       end},
      {:signed_response,
       fn ->
         BoundedAuthorityReportAdapter.sign_signed_response(
           %{
             iss: "urn:example:responder",
             aud: "urn:example:requester",
             iat: @now,
             status: 200,
             request_digest: :crypto.hash(:sha256, "request"),
             content: "body",
             context_digest: :crypto.hash(:sha256, "context"),
             provenance: []
           },
           holder_handle(),
           %{}
         )
       end},
      {:budget_window,
       fn ->
         BoundedAuthorityReportAdapter.sign_budget_window(
           %{
             jti: "urn:example:budget-window:telemetry",
             iss: "https://issuer.example.test",
             aud: "urn:example:acceptor",
             budget: "urn:example:budget",
             unit: "USD",
             grant_digest: :crypto.hash(:sha256, "grant"),
             allot: 100,
             seq: 1,
             window_start: @now,
             window_end: @now + 86_400,
             iat: @now,
             nbf: @now,
             exp: @now + 3600
           },
           issuer_handle(),
           %{}
         )
       end}
    ]

    for {object, call} <- objects_with_calls do
      {result, events} = capture_events(call)
      assert match?({:ok, _}, result), "#{object} happy path must succeed for the emission test"

      assert Enum.any?(events, fn
               {@prefix ++ [:start], _, %{object: ^object}} -> true
               _ -> false
             end),
             "no :start emission for #{object}"

      assert Enum.any?(events, fn
               {@prefix ++ [:stop], _, %{object: ^object, result_class: :ok}} -> true
               _ -> false
             end),
             "no :ok :stop emission for #{object}"
    end
  end

  test "artifact receipt and grant signers emit their own object atoms" do
    c = BoundedAuthorityReportAdapter.AcpFixtures.new(&start_supervised!/1)

    input = %{
      grant_compact: c.grant,
      invocation_id: BoundedAuthorityReportAdapter.AcpFixtures.invocation(),
      operation: "record",
      query: BoundedAuthorityReportAdapter.AcpFixtures.query()
    }

    {_unsigned, receipt, _commitment} =
      BoundedAuthorityReportAdapter.TerminalReceiptFixtures.unsigned()

    handle = {BoundedAuthorityReportAdapter.AcpTestHandle, c.holder}

    receipt_key =
      start_supervised!(
        {BoundedAuthorityReportAdapter.AcpTestHandle,
         {[:federation_envelope], "receipt", :ed25519}}
      )

    receipt_handle = {BoundedAuthorityReportAdapter.AcpTestHandle, receipt_key}

    child = BoundedAuthorityReportAdapter.GrantSiblingFixtures.delegated(c, &start_supervised!/1)

    offline =
      Map.put(c.grant_input, :limits, BoundedAuthorityReportAdapter.GrantSiblingFixtures.limits())

    budget = %{
      jti: "urn:example:budget:telemetry",
      iss: c.grant_input.issuer,
      aud: hd(c.grant_input.audiences),
      grant_digest: :crypto.hash(:sha256, c.grant),
      currency: "USD",
      cap: 100,
      spent: 25,
      seq: 1,
      window_start: 130,
      window_end: 180,
      iat: 140
    }

    issuer = {BoundedAuthorityReportAdapter.AcpTestHandle, c.issuer}

    calls = [
      offline_grant: fn -> BoundedAuthorityReportAdapter.sign_offline_grant(offline, issuer) end,
      budget_assertion: fn ->
        BoundedAuthorityReportAdapter.sign_budget_assertion(budget, issuer)
      end,
      delegated_grant: fn ->
        BoundedAuthorityReportAdapter.sign_delegated_grant(child.input, handle)
      end,
      query_projection: fn ->
        BoundedAuthorityReportAdapter.sign_query_projection(input, handle, issued_at: 150)
      end,
      terminal_receipt: fn ->
        BoundedAuthorityReportAdapter.sign_terminal_receipt(receipt, receipt_handle,
          issued_at: 150
        )
      end
    ]

    for {object, call} <- calls do
      {result, events} = capture_events(call)
      ok = match?({:ok, _}, result)
      assert ok

      assert Enum.map(events, fn {_, _, metadata} -> metadata end) == [
               %{object: object},
               %{object: object, result_class: :ok}
             ]
    end
  end

  test "an attested grant refusal uses the existing grant object and attestation class" do
    {result, events} =
      capture_events(fn ->
        BoundedAuthorityReportAdapter.V3.sign_attested_grant(%{}, nil, %{})
      end)

    assert result == {:error, :invalid_role_attestation}

    assert Enum.map(events, fn {_, _, metadata} -> metadata end) == [
             %{object: :grant},
             %{object: :grant, result_class: :invalid_role_attestation}
           ]
  end

  # --- sign_span never alters the signer's return ---------------------------------

  test "sign_span returns the wrapped value unchanged (ok and error shapes)" do
    assert Telemetry.sign_span(:report, fn -> {:ok, :envelope} end) == {:ok, :envelope}

    assert Telemetry.sign_span(:anchor, fn -> {:error, :signing_failed} end) ==
             {:error, :signing_failed}
  end

  # --- the shape validator refuses everything outside the closed surface ------------

  test "the emitters refuse unknown objects, unknown classes, and bad durations, emitting nothing" do
    # The refusal calls run INSIDE the captured fun: a mutation that makes a
    # refused emission both return the error tuple AND emit would be caught
    # here (the capture would see the event), not vacuously green.
    {results, events} =
      capture_events(fn ->
        {
          Telemetry.emit_start(:bogus),
          Telemetry.emit_stop(:report, -1, :ok),
          Telemetry.emit_stop(:report, 1, :bogus_class)
        }
      end)

    assert results ==
             {{:error, :telemetry_invalid}, {:error, :telemetry_invalid},
              {:error, :telemetry_invalid}}

    assert events == []
  end

  # --- docs parity ---------------------------------------------

  test "the telemetry reference enumerates exactly the emitter's classes and objects" do
    doc = File.read!("documentation/topics/reference/telemetry.md")

    for class <- Telemetry.classes() do
      assert doc =~ "| `:#{class}`",
             "documentation/topics/reference/telemetry.md must enumerate the class :#{class}"
    end

    for object <- Telemetry.objects() do
      assert doc =~ "| `:#{object}`",
             "documentation/topics/reference/telemetry.md must enumerate the object :#{object}"
    end

    # Vice versa, BOTH tables, phantom-capable: the reverse scans enumerate
    # EVERY `` | `:atom` | `` row in each table (not just the known atoms), so
    # a documented phantom row reds here instead of passing silent.
    doc_classes = section_atoms(doc, "Result classes (the classified outcome of a span):")
    doc_objects = section_atoms(doc, "Objects (one per object kind):")

    assert Enum.sort(doc_classes) == Enum.sort(Telemetry.classes()),
           "phantom or missing classes in the telemetry reference: #{inspect(doc_classes)}"

    assert Enum.sort(doc_objects) == Enum.sort(Telemetry.objects()),
           "phantom or missing objects in the telemetry reference: #{inspect(doc_objects)}"
  end

  # The doc segment from `marker` to the next paragraph break: one table's
  # scope. (Both tables live under a single heading, so the split anchors on
  # each table's lead-in sentence; the first \n\n is the gap between lead-in
  # and table, the second ends the table.)
  defp section_atoms(doc, marker) do
    [_, rest] = String.split(doc, marker <> "\n\n", parts: 2)
    [table, _rest] = String.split(rest, "\n\n", parts: 2)

    Regex.scan(~r/^\|\s*`:(\w+)`\s*\|/m, table)
    |> Enum.map(fn [_, atom] -> String.to_atom(atom) end)
    |> Enum.uniq()
  end
end

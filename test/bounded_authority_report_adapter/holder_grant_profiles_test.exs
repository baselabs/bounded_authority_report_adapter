defmodule BoundedAuthorityReportAdapter.HolderGrantProfilesTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord, as: Record
  alias BoundedAuthorityProtocol.{Delegation, OfflineGrant, V1, V2}
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.AcpFixtures, as: F
  alias BoundedAuthorityReportAdapter.AcpTestHandle, as: Handle
  alias BoundedAuthorityReportAdapter.GrantSiblingFixtures, as: G

  @opts %{issued_at: 150, proof_id: "00000000-0000-4000-8000-000000000002"}
  setup do
    c = F.new(&start_supervised!/1)
    %{c: c}
  end

  test "standard and offline consumption records bind the independent journal", %{c: c} do
    for grant <- [c.grant, G.offline(c)] do
      record = %Record{
        amount: 1,
        unit: "USD",
        endpoint: "https://agent.example/acp",
        event_time: 150,
        grant_id: c.grant_input.grant_id,
        invocation_id: F.invocation(),
        operation: "record",
        sequence: 1
      }

      bytes = F.ok!(Record.encode(record, %{}))
      input = artifact(grant, bytes)

      result =
        F.ok!(safe(fn -> Adapter.sign_detached_artifact(input, {Handle, c.holder}, @opts) end))

      credentials = struct!(V1.Credentials, result)

      expected = %Record.Expected{
        record: record,
        trusted_issuer: c.permission_expected.trusted_issuer,
        issuer: c.grant_input.issuer,
        audience: hd(c.grant_input.audiences),
        cast_arguments: {:object, []},
        evaluation_time: 150,
        clock_skew: 0,
        proof_max_age: 60,
        nonce: {:required, "challenge"},
        bounds: %{}
      }

      check(match?({:ok, _}, Record.check(credentials, bytes, expected)))
      changed = %{record | amount: 2}
      changed_bytes = F.ok!(Record.encode(changed, %{}))

      check(
        Record.check(credentials, changed_bytes, %{expected | record: changed}) ==
          {:error, :invalid}
      )

      check(Record.check(credentials, bytes, %{expected | record: changed}) == {:error, :invalid})
    end
  end

  test "offline HTTP proof verifies only in its offline profile", %{c: c} do
    grant = G.offline(c)
    input = G.report(grant)
    result = F.ok!(safe(fn -> Adapter.V2.sign_report(input, {Handle, c.holder}, @opts) end))
    credentials = struct!(V1.Credentials, result)
    check(match?({:ok, _}, OfflineGrant.check_envelope(credentials, G.expected(c))))
    check(V2.check_envelope(credentials, G.expected(c)) == {:error, :invalid})
  end

  test "delegated leaf proof verifies with its real chain and signed withdrawals", %{c: c} do
    child = G.delegated(c, &start_supervised!/1)
    check(match?({:ok, _}, Delegation.check_chain(child.chain, child.expected)))

    result =
      F.ok!(
        safe(fn ->
          Adapter.V2.sign_report(G.report(child.compact), {Handle, child.holder}, @opts)
        end)
      )

    expected_leaf =
      struct!(
        Delegation.ExpectedLeaf,
        Map.take(
          G.report(child.compact),
          [:method, :target_uri, :invocation_id, :operation, :cast_arguments]
        )
        |> Map.merge(%{proof_max_age: 60, nonce: {:required, "challenge"}})
      )

    check(
      match?(
        {:ok, _},
        Delegation.check_envelope(child.chain, result.proof, child.expected, expected_leaf)
      )
    )

    {withdrawn, expected} = G.chain(c, child.compact, [:crypto.hash(:sha256, child.compact)])

    check(
      Delegation.check_envelope(withdrawn, result.proof, expected, expected_leaf) ==
        {:error, :invalid}
    )

    check(V2.check_envelope(struct!(V1.Credentials, result), G.expected(c)) == {:error, :invalid})
  end

  test "major-2 offline and delegated proofs check the leaf holder and window before custody",
       %{c: c} do
    child = G.delegated(c, &start_supervised!/1)

    stranger =
      start_supervised!(
        {Handle,
         {[
            :holder_proof,
            :loopback_proof,
            :permission_answer_proof,
            :artifact_proof,
            :delegated_grant
          ], "stranger", :ed25519}}
      )

    for {compact, holder} <- [{G.offline(c), c.holder}, {child.compact, child.holder}] do
      report = G.report(compact)
      Handle.clear_calls(stranger)
      Handle.clear_calls(holder)

      assert {:error, :holder_key_mismatch} =
               Adapter.V2.sign_report(report, {Handle, stranger}, @opts)

      for issued_at <- [99, 200] do
        assert {:error, :grant_window_mismatch} =
                 Adapter.V2.sign_report(report, {Handle, holder}, %{@opts | issued_at: issued_at})
      end

      refute :sign in Handle.calls(stranger)
      refute :sign in Handle.calls(holder)
    end
  end

  test "all other holder paths refuse siblings before custody and permitted paths refuse wrong majors",
       %{c: c} do
    child = G.delegated(c, &start_supervised!/1)
    offline = G.offline(c)
    alternate = F.alternate_grants(c, &start_supervised!/1)

    for grant <- [alternate.standard, alternate.elliptic] do
      for call <- [
            fn -> Adapter.V2.sign_report(G.report(grant), {Handle, c.holder}, @opts) end,
            fn ->
              Adapter.sign_detached_artifact(artifact(grant, "record"), {Handle, c.holder}, @opts)
            end
          ] do
        Handle.clear_calls(c.holder)
        check(safe(call) == {:error, :invalid_report})
        check(Handle.calls(c.holder) == [])
      end
    end

    Handle.clear_calls(c.holder)

    check(
      Adapter.sign_detached_artifact(artifact(child.compact, "record"), {Handle, c.holder}, @opts) ==
        {:error, :invalid_report}
    )

    check(Handle.calls(c.holder) == [])

    for grant <- [offline, child.compact] do
      report = G.report(grant)

      calls = [
        fn -> Adapter.sign_report(report, {Handle, c.holder}, @opts) end,
        fn -> Adapter.V3.sign_report(report, {Handle, c.holder}, @opts) end,
        fn ->
          Adapter.sign_local_loopback_report(
            %{report | target_uri: "http://127.0.0.1:4000/record"},
            {Handle, c.holder},
            @opts
          )
        end,
        fn ->
          Adapter.sign_permission_answer(
            %{c.permission | grant_compact: grant},
            {Handle, c.holder},
            issued_at: 150
          )
        end,
        fn ->
          Adapter.sign_session_proof(
            %{c.session | grant_compact: grant},
            {Handle, c.holder},
            @opts
          )
        end,
        fn ->
          Adapter.sign_query_projection(
            %{
              grant_compact: grant,
              operation: "record",
              invocation_id: F.invocation(),
              query: F.query()
            },
            {Handle, c.holder},
            @opts
          )
        end
      ]

      for call <- calls do
        Handle.clear_calls(c.holder)
        check(safe(call) == {:error, :invalid_report})
        check(Handle.calls(c.holder) == [])
      end
    end
  end

  test "existing standard major-2 compacts remain exactly the public producer bytes", %{c: c} do
    report = G.report(c.grant)
    result = F.ok!(Adapter.V2.sign_report(report, {Handle, c.holder}, @opts))

    input =
      struct!(
        V2.Proof,
        Map.merge(report, %{
          holder_public_key: c.holder_public,
          issued_at: 150,
          proof_id: @opts.proof_id
        })
      )

    signing = F.ok!(V2.proof_signing_input(input, %{}))
    signature = F.ok!(Handle.fixture_signature(signing.message, c.holder))
    check(result.proof == F.ok!(V2.assemble_compact(signing, signature, %{})))
    bytes = "exact consumption bytes"
    input = artifact(c.grant, bytes)
    artifact_result = F.ok!(Adapter.sign_detached_artifact(input, {Handle, c.holder}, @opts))

    proof =
      struct!(
        Artifact.Proof,
        Map.merge(input, %{
          holder_public_key: c.holder_public,
          issued_at: 150,
          proof_id: @opts.proof_id
        })
      )

    signing = F.ok!(Artifact.proof_signing_input(proof, %{}))
    signature = F.ok!(Handle.fixture_signature(signing.message, c.holder))
    check(artifact_result.proof == F.ok!(Artifact.assemble_compact(signing, signature, %{})))
  end

  defp artifact(grant, bytes) do
    %{
      grant_compact: grant,
      invocation_id: F.invocation(),
      operation: "record",
      cast_arguments: {:object, []},
      nonce: "challenge",
      artifact_digest: F.ok!(Artifact.artifact_digest(bytes, %{})),
      artifact_format: "io.bounded-authority/consumption-record"
    }
  end

  defp safe(call) do
    call.()
  rescue
    _ -> flunk("holder signer did not return a closed result")
  end

  defp check(true), do: :ok
  defp check(_), do: flunk("holder grant profile invariant failed")
end

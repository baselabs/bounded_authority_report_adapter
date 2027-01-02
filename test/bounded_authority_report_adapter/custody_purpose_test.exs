defmodule BoundedAuthorityReportAdapter.CustodyPurposeTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.ActionApproval.V1, as: Approval
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
  alias BoundedAuthorityProtocol.BudgetWindow
  alias BoundedAuthorityProtocol.ContentAssertion
  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V2, as: ProtocolV2
  alias BoundedAuthorityProtocol.V3, as: ProtocolV3
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.TestKeys
  alias BoundedAuthorityReportAdapter.V2
  alias BoundedAuthorityReportAdapter.V3
  alias BoundedAuthorityReportAdapter.VersionedCustodian

  @now 1_750_000_000

  @purpose %{
    sign_report: :holder_proof,
    sign_local_loopback_report: :loopback_proof,
    sign_anchor: :chain_anchor,
    sign_grant: :grant,
    sign_attested_grant: :grant,
    sign_key_transition: :key_transition,
    sign_content_assertion: :content_assertion,
    sign_action_approval: :action_approval,
    sign_offline_grant: :offline_grant,
    sign_delegated_grant: :delegated_grant,
    sign_query_projection: :artifact_proof,
    sign_detached_artifact: :artifact_proof,
    sign_permission_answer: :permission_answer_proof,
    sign_session_proof: :holder_proof,
    sign_enforcement_acknowledgment: :enforcement_acknowledgment,
    sign_signed_response: :signed_response,
    sign_budget_window: :budget_window,
    sign_budget_assertion: :budget_assertion,
    sign_terminal_receipt: :federation_envelope
  }

  @output_fields %{
    sign_grant: :grant,
    sign_attested_grant: :grant,
    sign_anchor: :anchor,
    sign_key_transition: :key_transition,
    sign_content_assertion: :content_assertion,
    sign_action_approval: :content_assertion,
    sign_offline_grant: :grant,
    sign_delegated_grant: :grant,
    sign_enforcement_acknowledgment: :enforcement_acknowledgment,
    sign_signed_response: :signed_response,
    sign_budget_window: :budget_window,
    sign_budget_assertion: :budget_assertion
  }

  test "every shipped signer uses one version and rejects every other purpose before custody" do
    probes = probes()
    assert Enum.sort(Map.keys(probes)) == Enum.sort(shipped_signers())
    assert length(shipped_signers()) == 29

    for {{_module, function} = entry, {call, key}} <- probes do
      purpose = Map.fetch!(@purpose, function)
      store = VersionedCustodian.start(key, [purpose], rotate: :retain)
      handle = {VersionedCustodian, store}

      assert {:ok, result} = call.(handle), inspect(entry)

      assert [:snapshot, {:sign, ^purpose, 1, message, signature}] =
               VersionedCustodian.calls(store)

      assert Custody.purpose(message) == {:ok, purpose}
      assert VersionedCustodian.verifies?(key, message, signature)
      assert returned_signing_material(function, result) == {message, signature}

      empty = VersionedCustodian.start(key, [])
      assert call.({VersionedCustodian, empty}) == {:error, :invalid_key_handle}
      assert VersionedCustodian.calls(empty) == [:snapshot]
      VersionedCustodian.stop(empty)

      for other <- VersionedCustodian.purposes() -- [purpose] do
        denied = VersionedCustodian.start(key, [other])

        assert call.({VersionedCustodian, denied}) == {:error, :invalid_key_handle},
               inspect({entry, other})

        assert VersionedCustodian.calls(denied) == [:snapshot]

        # Both permissions are present, so the custody classifier has to detect the mismatch.
        direct = VersionedCustodian.start(key, [purpose, other])
        assert {:ok, {_, _, _, reference}} = VersionedCustodian.key_snapshot(direct)
        assert VersionedCustodian.sign(other, message, reference) == {:error, :purpose_mismatch}
        assert VersionedCustodian.calls(direct) == [:snapshot, :refused]
        VersionedCustodian.stop(denied)
        VersionedCustodian.stop(direct)
      end

      retired = VersionedCustodian.start(key, [purpose], rotate: :retire)
      assert call.({VersionedCustodian, retired}) == {:error, :signing_failed}, inspect(entry)
      assert VersionedCustodian.calls(retired) == [:snapshot, :refused]
      VersionedCustodian.stop(store)
      VersionedCustodian.stop(retired)
    end
  end

  test "every major uses the same purpose for each shared entry point" do
    probes = probes()
    majors = Enum.group_by(Map.keys(probes), &elem(&1, 1), &elem(&1, 0))
    shared = Map.filter(majors, fn {_function, modules} -> length(modules) > 1 end)
    assert Enum.sort(shared.sign_report) == Enum.sort([Adapter, V2, V3])

    for {function, modules} <- shared do
      expected = Map.fetch!(@purpose, function)

      for module <- modules do
        {call, key} = Map.fetch!(probes, {module, function})
        store = VersionedCustodian.start(key, [expected])

        try do
          assert {:ok, result} = call.({VersionedCustodian, store})
          {message, _signature} = returned_signing_material(function, result)
          assert Custody.purpose(message) == {:ok, expected}
        after
          VersionedCustodian.stop(store)
        end
      end
    end
  end

  defp returned_signing_material(:sign_terminal_receipt, %{signature: {:object, entries}}) do
    {:string, encoded} = List.keyfind(entries, "signature", 0) |> elem(1)
    {:ok, header} = entries |> List.keyfind("protected", 0) |> elem(1) |> V1.Jcs.encode(%{})

    {:ok, payload} =
      entries |> List.keyfind("signed_attributes", 0) |> elem(1) |> V1.Jcs.encode(%{})

    message = Base.url_encode64(header, padding: false) <> "." <> payload
    {message, Base.url_decode64!(encoded, padding: false)}
  end

  defp returned_signing_material(function, result) do
    field = Map.get(@output_fields, function, :proof)

    [header, payload, signature] = result |> Map.fetch!(field) |> :binary.split(".", [:global])
    {header <> "." <> payload, Base.url_decode64!(signature, padding: false)}
  end

  test "classifier is total over malformed and oversized input and recognizes the action approval purpose" do
    for bytes <- [nil, <<>>, "sign anything", "a.b.c", :binary.copy("a", 65_537)] do
      assert Custody.purpose(bytes) == {:error, :unclassified}
    end

    for size <- 1..128 do
      assert Custody.purpose(:crypto.strong_rand_bytes(size)) == {:error, :unclassified}
    end

    for {alg, typ} <- [{"EdDSA", "ba+content-assertion"}, {"ES256", "ba+content-assertion-es256"}] do
      header =
        Base.url_encode64(~s({"alg":"#{alg}","typ":"#{typ}"}), padding: false)

      payload = Base.url_encode64(~s({"profile":"bap-action-approval/1"}), padding: false)
      assert Custody.purpose(header <> "." <> payload) == {:ok, :action_approval}
    end

    header = Base.url_encode64(~s({"alg":"EdDSA","typ":"ba+content-assertion"}), padding: false)

    payload =
      Base.url_encode64(~s({"profile":"ordinary","profile":"bap-action-approval/1"}),
        padding: false
      )

    assert Custody.purpose(header <> "." <> payload) == {:error, :unclassified}

    standard = Base.url_encode64(~s({"alg":"EdDSA","typ":"dpop+jwt"}), padding: false)

    assert Custody.purpose(standard <> "." <> :binary.copy("a", 65_537)) ==
             {:error, :unclassified}

    for header <- [
          ~s({"alg":"EdDSA","typ":"dpop+jwt","typ":"ba+cap"}),
          ~s({"alg":"EdDSA","typ":"dpop+jwt","b64":false}),
          ~s({"alg":"EdDSA","typ":"unknown"}),
          ~s({"alg":"ES256","typ":"ba+content-assertion"})
        ] do
      encoded = Base.url_encode64(header, padding: false)
      claims = Base.url_encode64(~s({"profile":"bap-action-approval/1"}), padding: false)
      assert Custody.purpose(encoded <> "." <> claims) == {:error, :unclassified}
    end

    probe = Custody.diagnostic_probe()
    assert :binary.match(probe, ".") == :nomatch
    assert Custody.purpose(probe) == {:ok, :diagnostic_probe}
    assert Custody.purpose(probe <> "!") == {:error, :unclassified}
  end

  # Application modules compiled from lib/, excluding test-support modules.
  defp shipped_signers do
    {:ok, modules} = :application.get_key(:bounded_authority_report_adapter, :modules)
    lib_root = Path.expand("../../lib", __DIR__) <> "/"

    for module <- modules,
        {:module, ^module} = Code.ensure_loaded(module),
        String.starts_with?(to_string(module.module_info(:compile)[:source]), lib_root),
        {name, 3} <- module.__info__(:functions),
        String.starts_with?(Atom.to_string(name), "sign_"),
        do: {module, name}
  end

  defp key(suite, key_id) do
    {public, private} =
      case suite do
        :ed25519 -> :crypto.generate_key(:eddsa, :ed25519)
        :p256 -> :crypto.generate_key(:ecdh, :prime256v1)
      end

    %{suite: suite, key_id: key_id, public: public, private: private}
  end

  defp issue_grant(signer, key, input) do
    store = VersionedCustodian.start(key, [:grant])

    try do
      signer.(input, {VersionedCustodian, store})
    after
      VersionedCustodian.stop(store)
    end
  end

  defp grant_input(holder, operation_module) do
    {:ok, holder_thumbprint} = Adapter.public_key_thumbprint(holder.public)

    %{
      issuer: "https://issuer.example",
      grant_id: "urn:example:grant:probe",
      audiences: ["https://api.example"],
      issued_at: @now,
      not_before: @now,
      expires_at: @now + 3600,
      holder_thumbprint: holder_thumbprint,
      operations: [struct(operation_module, name: "probe", selectors: [:all])]
    }
  end

  defp report(grant, target_uri) do
    %{
      grant_compact: grant,
      operation: "probe",
      method: "POST",
      target_uri: target_uri,
      invocation_id: "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
      cast_arguments: {:object, []},
      nonce: "probe-nonce"
    }
  end

  defp anchor_input do
    %{
      anchor_id: "urn:example:anchor:probe",
      chain_id: "urn:example:chain:probe",
      sequence: 1,
      chain_hash: :crypto.hash(:sha256, "probe")
    }
  end

  defp transition_input(next) do
    %{
      transition_id: "urn:example:transition:probe",
      chain_id: "urn:example:chain:probe",
      effective_at: @now,
      next_key_id: next.key_id,
      next_public_key: next.public
    }
  end

  defp probes do
    issuer = key(:ed25519, "issuer")
    holder = key(:ed25519, "holder")
    next = key(:ed25519, "next")
    ec_issuer = key(:p256, "ec-issuer")
    ec_holder = key(:p256, "ec-holder")
    ec_next = key(:p256, "ec-next")
    ec_attested_opts = %{role_attestation: TestKeys.ec_role_attestation(ec_issuer, @now)}

    {:ok, %{grant: grant}} =
      issue_grant(&Adapter.sign_grant/2, issuer, grant_input(holder, V1.Operation))

    {:ok, %{grant: ec_grant}} =
      issue_grant(&V3.sign_grant/2, ec_issuer, grant_input(ec_holder, ProtocolV3.Operation))

    {:ok, %{grant: range_grant}} =
      issue_grant(&V2.sign_grant/2, issuer, grant_input(holder, ProtocolV2.Operation))

    range_grant_in = grant_input(holder, ProtocolV2.Operation)

    {:ok, artifact_digest} =
      DetachedArtifact.artifact_digest("probe", %{})

    artifact =
      Map.merge(report(range_grant, "https://api.example/probe"), %{
        artifact_digest: artifact_digest,
        artifact_format: "probe"
      })

    permission = %{
      grant_compact: range_grant,
      proof_id: "urn:example:permission:probe",
      invocation_id: "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
      request: %{operation: "probe", cast_arguments: {:object, []}, session_id: "session:probe"},
      selected_option: "allow"
    }

    session = %{
      grant_compact: range_grant,
      invocation_id: permission.invocation_id,
      target_uri: "https://api.example/probe",
      working_directory: "/work",
      roots: [%{"path" => "/work", "mode" => "read"}],
      tool_servers: [],
      bounds_digest: :crypto.hash(:sha256, "bounds"),
      statement_digest: :crypto.hash(:sha256, "statement"),
      nonce: "challenge"
    }

    acknowledgment = %{
      bounds_digest: session.bounds_digest,
      statement_digest: session.statement_digest,
      invocation_id: permission.invocation_id,
      session_id: "session:probe",
      mechanisms: [%{"member" => "/publication", "mechanism" => "deny-all"}]
    }

    grant_in = grant_input(holder, V1.Operation)
    ec_grant_in = grant_input(ec_holder, ProtocolV3.Operation)

    {:ok, content_digest} = ContentAssertion.V1.content_digest("probe", %{})

    assertion = %{
      jti: "urn:example:assertion:probe",
      iss: "urn:example:issuer",
      aud: "urn:example:audience",
      sub: "urn:example:subject",
      profile: "urn:example:profile/1",
      profile_digest: :crypto.hash(:sha256, "profile"),
      content_digest: content_digest,
      gen: 1,
      prev: <<0::256>>,
      iat: @now,
      nbf: @now,
      exp: @now + 3600
    }

    response = %{
      iss: "urn:example:responder",
      aud: "urn:example:requester",
      iat: @now,
      status: 200,
      request_digest: :crypto.hash(:sha256, "probe request"),
      content: "probe body",
      context_digest: :crypto.hash(:sha256, "probe context"),
      provenance: ["probe"]
    }

    {:ok, grant_digest} = BudgetWindow.V1.grant_digest(grant, %{})

    budget_window = %{
      jti: "urn:example:budget-window:probe",
      iss: "https://issuer.example",
      aud: "urn:example:acceptor:probe",
      budget: "urn:example:budget:probe",
      unit: "USD",
      grant_digest: grant_digest,
      allot: 100,
      seq: 1,
      window_start: @now,
      window_end: @now + 86_400,
      iat: @now,
      nbf: @now,
      exp: @now + 3600
    }

    offline =
      Map.put(range_grant_in, :limits, %BoundedAuthorityProtocol.OfflineGrant.Limits{
        count: 10,
        currency: "USD",
        value: 100,
        window_end: @now + 1800,
        freshness: 60
      })

    budget_assertion = %{
      jti: "urn:example:budget:probe",
      iss: range_grant_in.issuer,
      aud: hd(range_grant_in.audiences),
      grant_digest: :crypto.hash(:sha256, range_grant),
      currency: "USD",
      cap: 100,
      spent: 25,
      seq: 1,
      window_start: @now,
      window_end: @now + 1800,
      iat: @now
    }

    delegated =
      Map.merge(range_grant_in, %{
        parent_compact: range_grant,
        grant_id: "urn:example:child:probe",
        depth: 1,
        offline: nil
      })

    approval = %{
      record: %Approval.Record{
        request_id: "urn:example:request:probe",
        revision_digest: :crypto.hash(:sha256, "revision"),
        subject: "probe",
        action: "publish",
        resources: ["probe"],
        approver_role: "editor"
      },
      jti: "urn:example:approval:probe",
      iss: "urn:example:issuer",
      aud: "urn:example:audience",
      iat: @now,
      nbf: @now,
      exp: @now + 60
    }

    opts = %{issued_at: @now, proof_id: "urn:example:proof:probe"}

    %{
      {Adapter, :sign_action_approval} =>
        {fn handle -> Adapter.sign_action_approval(approval, handle, %{}) end, holder},
      {V3, :sign_action_approval} =>
        {fn handle -> V3.sign_action_approval(approval, handle, %{}) end, ec_holder},
      {V3, :sign_content_assertion} =>
        {fn handle -> V3.sign_content_assertion(assertion, handle, %{}) end, ec_holder},
      {Adapter, :sign_permission_answer} =>
        {fn handle -> Adapter.sign_permission_answer(permission, handle, %{issued_at: @now}) end,
         holder},
      {Adapter, :sign_session_proof} =>
        {fn handle -> Adapter.sign_session_proof(session, handle, opts) end, holder},
      {Adapter, :sign_enforcement_acknowledgment} =>
        {fn handle ->
           Adapter.sign_enforcement_acknowledgment(acknowledgment, handle, %{issued_at: @now})
         end, holder},
      {Adapter, :sign_offline_grant} =>
        {fn handle -> Adapter.sign_offline_grant(offline, handle, %{}) end, issuer},
      {Adapter, :sign_budget_assertion} =>
        {fn handle -> Adapter.sign_budget_assertion(budget_assertion, handle, %{}) end, issuer},
      {Adapter, :sign_delegated_grant} =>
        {fn handle -> Adapter.sign_delegated_grant(delegated, handle, %{}) end, holder},
      {Adapter, :sign_terminal_receipt} =>
        {fn handle ->
           Adapter.sign_terminal_receipt(
             %{
               content_digest:
                 "sha-256:" <>
                   Base.url_encode64(:crypto.hash(:sha256, "terminal"), padding: false)
             },
             handle,
             %{}
           )
         end, holder},
      {Adapter, :sign_query_projection} =>
        {fn handle ->
           Adapter.sign_query_projection(
             %{
               grant_compact: range_grant,
               invocation_id: permission.invocation_id,
               operation: "probe",
               query: BoundedAuthorityReportAdapter.AcpFixtures.query()
             },
             handle,
             opts
           )
         end, holder},
      {Adapter, :sign_detached_artifact} =>
        {fn handle -> Adapter.sign_detached_artifact(artifact, handle, opts) end, holder},
      {V2, :sign_report} =>
        {fn handle ->
           V2.sign_report(
             report(range_grant, "https://api.example/probe"),
             handle,
             opts
           )
         end, holder},
      {V2, :sign_grant} => {fn handle -> V2.sign_grant(range_grant_in, handle, %{}) end, issuer},
      {V2, :sign_anchor} =>
        {fn handle -> V2.sign_anchor(anchor_input(), handle, %{}) end, holder},
      {V2, :sign_key_transition} =>
        {fn handle ->
           V2.sign_key_transition(
             transition_input(next),
             handle,
             %{}
           )
         end, holder},
      {Adapter, :sign_signed_response} =>
        {fn handle -> Adapter.sign_signed_response(response, handle, %{}) end, holder},
      {Adapter, :sign_budget_window} =>
        {fn handle -> Adapter.sign_budget_window(budget_window, handle, %{}) end, issuer},
      {Adapter, :sign_report} =>
        {fn handle ->
           Adapter.sign_report(
             report(grant, "https://api.example/probe"),
             handle,
             opts
           )
         end, holder},
      {Adapter, :sign_local_loopback_report} =>
        {fn handle ->
           Adapter.sign_local_loopback_report(
             report(grant, "http://127.0.0.1:4000/probe"),
             handle,
             opts
           )
         end, holder},
      {Adapter, :sign_grant} =>
        {fn handle -> Adapter.sign_grant(grant_in, handle, %{}) end, issuer},
      {Adapter, :sign_anchor} =>
        {fn handle -> Adapter.sign_anchor(anchor_input(), handle, %{}) end, holder},
      {Adapter, :sign_key_transition} =>
        {fn handle -> Adapter.sign_key_transition(transition_input(next), handle, %{}) end,
         holder},
      {Adapter, :sign_content_assertion} =>
        {fn handle -> Adapter.sign_content_assertion(assertion, handle, %{}) end, holder},
      {V3, :sign_report} =>
        {fn handle ->
           V3.sign_report(
             report(ec_grant, "https://api.example/probe"),
             handle,
             opts
           )
         end, ec_holder},
      {V3, :sign_grant} => {fn handle -> V3.sign_grant(ec_grant_in, handle, %{}) end, ec_issuer},
      {V3, :sign_attested_grant} =>
        {fn handle -> V3.sign_attested_grant(ec_grant_in, handle, ec_attested_opts) end,
         ec_issuer},
      {V3, :sign_anchor} =>
        {fn handle -> V3.sign_anchor(anchor_input(), handle, %{}) end, ec_holder},
      {V3, :sign_key_transition} =>
        {fn handle -> V3.sign_key_transition(transition_input(ec_next), handle, %{}) end,
         ec_holder}
    }
  end
end

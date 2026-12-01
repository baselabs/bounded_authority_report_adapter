defmodule BoundedAuthorityReportAdapter.CustodyPurposeTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.ActionApproval.V1, as: Approval
  alias BoundedAuthorityProtocol.ContentAssertion
  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V3, as: ProtocolV3
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.V3
  alias BoundedAuthorityReportAdapter.VersionedCustodian

  @now 1_750_000_000

  @purpose %{
    sign_report: :holder_proof,
    sign_local_loopback_report: :loopback_proof,
    sign_anchor: :chain_anchor,
    sign_grant: :grant,
    sign_key_transition: :key_transition,
    sign_content_assertion: :content_assertion,
    sign_action_approval: :action_approval
  }

  @output_fields %{
    sign_grant: :grant,
    sign_anchor: :anchor,
    sign_key_transition: :key_transition,
    sign_content_assertion: :content_assertion,
    sign_action_approval: :content_assertion
  }

  test "every shipped signer uses one version and rejects every other purpose before custody" do
    probes = probes()
    assert Enum.sort(Map.keys(probes)) == Enum.sort(shipped_signers())
    assert length(shipped_signers()) == 13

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

  test "both suite aliases use the same purpose for each shared entry point" do
    probes = probes()

    for function <- Map.keys(@purpose) -- [:sign_local_loopback_report] do
      expected = Map.fetch!(@purpose, function)

      for module <- [Adapter, V3] do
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

    {:ok, %{grant: grant}} =
      issue_grant(&Adapter.sign_grant/2, issuer, grant_input(holder, V1.Operation))

    {:ok, %{grant: ec_grant}} =
      issue_grant(&V3.sign_grant/2, ec_issuer, grant_input(ec_holder, ProtocolV3.Operation))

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
      {V3, :sign_anchor} =>
        {fn handle -> V3.sign_anchor(anchor_input(), handle, %{}) end, ec_holder},
      {V3, :sign_key_transition} =>
        {fn handle -> V3.sign_key_transition(transition_input(ec_next), handle, %{}) end,
         ec_holder}
    }
  end
end

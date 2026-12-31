defmodule BoundedAuthorityReportAdapter.RangeAndArtifactTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.V2, as: Signer

  defmodule Handle do
    @behaviour BoundedAuthorityReportAdapter
    def key_snapshot(key), do: {:ok, {key.id, key.public, key.purposes, key}}

    def sign(purpose, message, key) do
      with true <- purpose in key.purposes,
           {:ok, ^purpose} <- BoundedAuthorityReportAdapter.Custody.purpose(message) do
        send(key.owner, {:signed, message})
        {:ok, :crypto.sign(:eddsa, :none, message, [key.private, :ed25519])}
      else
        _ -> {:error, :purpose_mismatch}
      end
    end
  end

  defp key(purposes, id) do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    %{public: public, private: private, purposes: purposes, id: id, owner: self()}
  end

  setup do
    issuer = key([:grant, :chain_anchor, :key_transition], "issuer")
    holder = key([:holder_proof, :artifact_proof, :chain_anchor, :key_transition], "holder")
    {:ok, thumbprint} = Adapter.public_key_thumbprint(holder.public)

    grant_input = %{
      issuer: "https://issuer.example",
      grant_id: "urn:example:grant:2",
      audiences: ["https://receiver.example"],
      issued_at: 100,
      not_before: 100,
      expires_at: 200,
      holder_thumbprint: thumbprint,
      operations: [%V2.Operation{name: "record", selectors: [{:lte, ["count"], {:integer, 10}}]}]
    }

    {:ok, %{grant: grant}} = Signer.sign_grant(grant_input, {Handle, issuer})
    assert_receive {:signed, _}
    args = {:object, [{"count", {:integer, 5}}]}
    {:ok, digest} = Artifact.artifact_digest("exact artifact bytes", %{})

    artifact = %{
      grant_compact: grant,
      invocation_id: "00000000-0000-4000-8000-000000000001",
      operation: "record",
      cast_arguments: args,
      artifact_digest: digest,
      artifact_format: "example-record",
      nonce: "challenge"
    }

    expected = %Artifact.ExpectedArtifact{
      trusted_issuer: %V1.TrustedIssuer{
        key_id: issuer.id,
        public_key: issuer.public
      },
      issuer: grant_input.issuer,
      audience: hd(grant_input.audiences),
      invocation_id: artifact.invocation_id,
      operation: artifact.operation,
      cast_arguments: args,
      artifact_digest: digest,
      artifact_format: artifact.artifact_format,
      evaluation_time: 150,
      clock_skew: 0,
      proof_max_age: 60,
      nonce: {:required, "challenge"},
      bounds: V1.Bounds.maximum()
    }

    %{
      issuer: issuer,
      holder: holder,
      grant_input: grant_input,
      grant: grant,
      artifact: artifact,
      expected: expected,
      opts: [issued_at: 150, proof_id: "00000000-0000-4000-8000-000000000002"]
    }
  end

  test "major-2 range grant and detached proof verify with exact producer bytes", c do
    assert {:ok, envelope} =
             Adapter.sign_detached_artifact(c.artifact, {Handle, c.holder}, c.opts)

    assert envelope.grant == c.grant
    assert {:ok, facts} = Artifact.check_envelope(struct!(V1.Credentials, envelope), c.expected)
    assert facts.authorization == :not_evaluated

    proof =
      struct!(
        Artifact.Proof,
        Map.merge(c.artifact, %{
          holder_public_key: c.holder.public,
          issued_at: 150,
          proof_id: Keyword.fetch!(c.opts, :proof_id)
        })
      )

    assert {:ok, signing} = Artifact.proof_signing_input(proof, %{})
    assert_receive {:signed, message}
    assert message == signing.message

    assert {:ok, envelope} ==
             Adapter.sign_detached_artifact(c.artifact, {Handle, c.holder}, Map.new(c.opts))
  end

  test "artifact, format, invocation, arguments, audience and nonce are independently bound", c do
    {:ok, envelope} = Adapter.sign_detached_artifact(c.artifact, {Handle, c.holder}, c.opts)
    credentials = struct!(V1.Credentials, envelope)

    for {field, changed} <- [
          artifact_digest: :crypto.hash(:sha256, "other"),
          artifact_format: "other",
          invocation_id: "00000000-0000-4000-8000-000000000003",
          cast_arguments: {:object, [{"count", {:integer, 6}}]},
          audience: "https://other.example",
          nonce: {:required, "other"}
        ] do
      assert {:error, :invalid} =
               Artifact.check_envelope(credentials, Map.put(c.expected, field, changed))
    end
  end

  test "fresh transport proofs retain recovery identity but changed artifacts do not", c do
    {:ok, first} = Adapter.sign_detached_artifact(c.artifact, {Handle, c.holder}, c.opts)

    {:ok, second} =
      Adapter.sign_detached_artifact(c.artifact, {Handle, c.holder},
        issued_at: 151,
        proof_id: "00000000-0000-4000-8000-000000000004"
      )

    assert first.proof != second.proof
    {:ok, a} = Artifact.check_envelope(struct!(V1.Credentials, first), c.expected)

    {:ok, b} =
      Artifact.check_envelope(struct!(V1.Credentials, second), %{
        c.expected
        | evaluation_time: 151
      })

    context = %Artifact.RecoveryContext{
      authority_scope: "example",
      caller_identity: "holder",
      cast_arguments: c.artifact.cast_arguments
    }

    assert Artifact.recovery_fingerprint_for_facts(a, context, %{}) ==
             Artifact.recovery_fingerprint_for_facts(b, context, %{})

    assert match?({:ok, _}, Artifact.recovery_fingerprint_for_facts(a, context, %{}))
    {:ok, digest} = Artifact.artifact_digest("changed bytes", %{})

    {:ok, changed} =
      Adapter.sign_detached_artifact(
        %{c.artifact | artifact_digest: digest},
        {Handle, c.holder},
        c.opts
      )

    {:ok, changed_facts} =
      Artifact.check_envelope(struct!(V1.Credentials, changed), %{
        c.expected
        | artifact_digest: digest
      })

    refute Artifact.recovery_fingerprint_for_facts(a, context, %{}) ==
             Artifact.recovery_fingerprint_for_facts(changed_facts, context, %{})
  end

  test "every new signer carries caller bounds through final compact assembly", c do
    report =
      Map.merge(c.artifact, %{method: "POST", target_uri: "https://receiver.example/record"})

    anchor = %{
      anchor_id: "urn:example:anchor",
      chain_id: "urn:example:chain",
      sequence: 1,
      chain_hash: :crypto.hash(:sha256, "chain")
    }

    next = key([:holder_proof, :artifact_proof, :chain_anchor, :key_transition], "next")

    transition = %{
      transition_id: "urn:example:transition",
      chain_id: anchor.chain_id,
      effective_at: 150,
      next_key_id: next.id,
      next_public_key: next.public
    }

    cases = [
      {:proof,
       fn bounds ->
         Signer.sign_report(report, {Handle, c.holder}, Keyword.put(c.opts, :bounds, bounds))
       end},
      {:proof,
       fn bounds ->
         Adapter.sign_detached_artifact(
           c.artifact,
           {Handle, c.holder},
           Keyword.put(c.opts, :bounds, bounds)
         )
       end},
      {:grant,
       fn bounds -> Signer.sign_grant(c.grant_input, {Handle, c.issuer}, bounds: bounds) end},
      {:anchor,
       fn bounds ->
         Signer.sign_anchor(anchor, {Handle, c.issuer}, bounds: bounds, anchored_at: 150)
       end},
      {:key_transition,
       fn bounds -> Signer.sign_key_transition(transition, {Handle, c.issuer}, bounds: bounds) end}
    ]

    for {field, sign} <- cases do
      assert {:ok, result} = sign.(%{})

      assert {:error, {:producer_error, :invalid}} =
               sign.(%{compact_bytes: byte_size(Map.fetch!(result, field)) - 1})
    end
  end

  def capture_telemetry(event, measurements, metadata, owner) do
    if self() == owner, do: send(owner, {:telemetry_event, event, measurements, metadata})
  end

  test "detached signer telemetry remains closed and value-free on success and failure", c do
    prefix = [:bounded_authority_report_adapter, :sign]
    id = {__MODULE__, self()}

    :ok =
      :telemetry.attach_many(
        id,
        [prefix ++ [:start], prefix ++ [:stop]],
        &__MODULE__.capture_telemetry/4,
        self()
      )

    on_exit(fn -> :telemetry.detach(id) end)

    for {opts, expected_class} <- [{c.opts, :ok}, {nil, :invalid_input}] do
      _result = Adapter.sign_detached_artifact(c.artifact, {Handle, c.holder}, opts)

      assert_receive {:telemetry_event, [:bounded_authority_report_adapter, :sign, :start],
                      %{count: 1}, %{object: :detached_artifact} = start}

      assert Map.keys(start) == [:object]

      assert_receive {:telemetry_event, [:bounded_authority_report_adapter, :sign, :stop],
                      %{duration: duration} = measurements, metadata}

      assert is_integer(duration) and duration >= 0
      assert Map.keys(measurements) == [:duration]
      assert metadata == %{object: :detached_artifact, result_class: expected_class}
    end
  end

  test "wrong keys and rotation fail at the signer", c do
    other = key([:holder_proof, :artifact_proof, :chain_anchor, :key_transition], "other")

    assert {:error, :signing_failed} =
             Adapter.sign_detached_artifact(
               c.artifact,
               {Handle, %{c.holder | private: other.private}},
               c.opts
             )

    assert {:error, :signing_failed} =
             Signer.sign_grant(
               c.grant_input,
               {Handle, %{c.issuer | private: other.private}}
             )
  end

  test "options, wrong majors and producer bounds fail before signing", c do
    for opts <- [nil, [typo: true], [issued_at: nil], [proof_id: "a", proof_id: "b"]] do
      assert {:error, :invalid_report} =
               Adapter.sign_detached_artifact(c.artifact, {Handle, c.holder}, opts)
    end

    assert {:error, {:producer_error, :invalid}} =
             Adapter.sign_detached_artifact(
               c.artifact,
               {Handle, c.holder},
               Keyword.put(c.opts, :bounds, %{operation_bytes: 1})
             )

    for digest <- [<<>>, <<0::256>>, <<1>>] do
      assert {:error, {:producer_error, :invalid}} =
               Adapter.sign_detached_artifact(
                 %{c.artifact | artifact_digest: digest},
                 {Handle, c.holder},
                 c.opts
               )
    end

    v1_input = %{c.grant_input | operations: [%V1.Operation{name: "record", selectors: [:all]}]}
    {:ok, %{grant: v1}} = Adapter.sign_grant(v1_input, {Handle, c.issuer})
    assert_receive {:signed, _}

    assert {:error, :invalid_report} =
             Adapter.sign_detached_artifact(
               %{c.artifact | grant_compact: v1},
               {Handle, c.holder},
               c.opts
             )

    refute_receive {:signed, _}
  end

  test "grant purpose and optional attestation are preserved in V2", c do
    assert {:error, :invalid_key_handle} = Signer.sign_grant(c.grant_input, {Handle, c.holder})

    assert {:error, :invalid_role_attestation} =
             Signer.sign_grant(
               c.grant_input,
               {Handle, c.issuer},
               role_attestation: nil
             )

    refute_receive {:signed, _}
  end

  test "HTTP major 2 verifies and rejects both other majors", c do
    report =
      Map.merge(c.artifact, %{method: "POST", target_uri: "https://receiver.example/record"})

    {:ok, envelope} = Signer.sign_report(report, {Handle, c.holder}, c.opts)

    expected = %V1.ExpectedRequest{
      trusted_issuer: c.expected.trusted_issuer,
      issuer: c.expected.issuer,
      audience: c.expected.audience,
      invocation_id: report.invocation_id,
      operation: report.operation,
      method: report.method,
      target_uri: report.target_uri,
      cast_arguments: report.cast_arguments,
      evaluation_time: 150,
      clock_skew: 0,
      proof_max_age: 60,
      nonce: {:required, "challenge"},
      bounds: V1.Bounds.maximum()
    }

    credentials = struct!(V1.Credentials, envelope)
    assert {:ok, _} = V2.check_envelope(credentials, expected)
    assert {:error, :invalid} = V1.check_envelope(credentials, expected)
    assert {:error, :invalid} = BoundedAuthorityProtocol.V3.check_envelope(credentials, expected)
    assert {:error, :invalid_report} = Adapter.sign_report(report, {Handle, c.holder}, c.opts)
  end

  test "V2 anchors and key transitions preserve identity and exact canonical signing inputs", c do
    next = key([:grant], "next")

    anchor = %{
      anchor_id: "urn:example:anchor",
      chain_id: "urn:example:chain",
      sequence: 1,
      chain_hash: :crypto.hash(:sha256, "chain")
    }

    assert {:ok, %{anchor: compact}} =
             Signer.sign_anchor(anchor, {Handle, c.issuer}, anchored_at: 150)

    producer =
      struct!(
        V1.BoundaryAnchor,
        Map.merge(anchor, %{anchored_at: 150, key_id: c.issuer.id, public_key: c.issuer.public})
      )

    {:ok, input} = V2.boundary_anchor_signing_input(producer, %{})
    assert_receive {:signed, message}
    assert input.message == message
    signature = :crypto.sign(:eddsa, :none, input.message, [c.issuer.private, :ed25519])
    assert {:ok, compact} == V2.assemble_compact(input, signature)

    transition = %{
      transition_id: "urn:example:transition",
      chain_id: anchor.chain_id,
      effective_at: 150,
      next_key_id: next.id,
      next_public_key: next.public
    }

    assert {:ok, %{key_transition: compact}} =
             Signer.sign_key_transition(transition, {Handle, c.issuer})

    producer =
      struct!(
        V1.KeyTransition,
        Map.merge(transition, %{
          current_key_id: c.issuer.id,
          current_public_key: c.issuer.public
        })
      )

    {:ok, input} = V2.key_transition_signing_input(producer, %{})
    assert_receive {:signed, message}
    assert input.message == message
    signature = :crypto.sign(:eddsa, :none, input.message, [c.issuer.private, :ed25519])
    assert {:ok, compact} == V2.assemble_compact(input, signature)
  end
end

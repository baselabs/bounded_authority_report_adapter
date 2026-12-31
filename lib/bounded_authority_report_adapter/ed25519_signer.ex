defmodule BoundedAuthorityReportAdapter.Ed25519Signer do
  @moduledoc false
  # Signs the objects contract majors 1 and 2 share, and owns the signing tail that every
  # Ed25519 object uses, including the profile objects in ProfileSigner. The public modules
  # hold the documentation, types and specs. `protocol` is BoundedAuthorityProtocol.V1 or
  # .V2; nothing is inferred from a credential.

  alias BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1, as: LocalLoopbackHttp
  alias BoundedAuthorityProtocol.Delegation
  alias BoundedAuthorityProtocol.Ed25519
  alias BoundedAuthorityProtocol.OfflineGrant
  alias BoundedAuthorityProtocol.RoleAttestation.V1, as: RoleAttestation
  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityReportAdapter.ContentSigner
  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.Options
  alias BoundedAuthorityReportAdapter.Telemetry

  import Bitwise

  def report(report, handle, opts, protocol),
    do: sign_proof(:report, :holder_proof, report, handle, opts, protocol, protocol)

  def local_loopback_report(report, handle, opts) do
    sign_proof(
      :local_loopback_report,
      :loopback_proof,
      report,
      handle,
      opts,
      V1,
      LocalLoopbackHttp
    )
  end

  # `protocol` decodes the grant; `profile` produces and assembles the proof. The protocol
  # package pairs each producer with its own assembler, so a mismatched pair fails closed.
  defp sign_proof(object, purpose, report, handle, opts, protocol, profile) do
    Telemetry.sign_span(object, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_report, :report),
           bounds = Map.get(opts, :bounds, %{}),
           issued_at = Map.get(opts, :issued_at, System.system_time(:second)),
           {:ok, report, grant} <- validate_report(report, protocol),
           :ok <- validate_purpose_nonce(purpose, report.nonce),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, purpose),
           proof = build_proof(report, snapshot.public_key, opts, issued_at, protocol),
           {:ok, signing_input} <- produced(profile.proof_signing_input(proof, bounds)),
           :ok <- validate_grant_for_proof(grant, snapshot.public_key, issued_at),
           :ok <- validate_operation_for_proof(grant, report, bounds, protocol),
           {:ok, compact} <-
             sign_and_assemble(snapshot, signing_input, bounds, &profile.assemble_compact/3) do
        {:ok, %{grant: report.grant_compact, proof: compact}}
      end
    end)
  end

  def anchor(input, handle, opts, protocol) do
    Telemetry.sign_span(:anchor, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_anchor, :anchor),
           bounds = Map.get(opts, :bounds, %{}),
           anchored_at = Map.get(opts, :anchored_at, System.system_time(:second)),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :chain_anchor),
           {:ok, anchor} <- build_anchor(input, snapshot, anchored_at),
           {:ok, signing_input} <-
             produced(protocol.boundary_anchor_signing_input(anchor, bounds)),
           {:ok, compact} <-
             sign_and_assemble(snapshot, signing_input, bounds, &protocol.assemble_compact/3) do
        {:ok, %{anchor: compact}}
      end
    end)
  end

  def grant(input, handle, opts, protocol) do
    Telemetry.sign_span(:grant, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_grant, :grant),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :grant),
           :ok <- role_attestation_gate(opts, snapshot, bounds),
           {:ok, grant} <- build_grant(input, snapshot.key_id, protocol),
           {:ok, signing_input} <- produced(protocol.grant_signing_input(grant, bounds)),
           {:ok, compact} <-
             sign_and_assemble(snapshot, signing_input, bounds, &protocol.assemble_compact/3) do
        {:ok, %{grant: compact}}
      end
    end)
  end

  def key_transition(input, handle, opts, protocol) do
    Telemetry.sign_span(:key_transition, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_transition, :key_transition),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :key_transition),
           {:ok, transition} <- build_key_transition(input, snapshot),
           {:ok, signing_input} <-
             produced(protocol.key_transition_signing_input(transition, bounds)),
           {:ok, compact} <-
             sign_and_assemble(snapshot, signing_input, bounds, &protocol.assemble_compact/3) do
        {:ok, %{key_transition: compact}}
      end
    end)
  end

  def content_assertion(input, handle, opts) do
    Telemetry.sign_span(:content_assertion, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_content_assertion, :content_assertion),
           :ok <- ContentSigner.standalone_profile(input),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :content_assertion),
           do: produce_content(input, snapshot, Map.get(opts, :bounds, %{}))
    end)
  end

  def action_approval(input, handle, opts) do
    Telemetry.sign_span(:action_approval, fn ->
      ContentSigner.approval(input, opts, &sign_approval(&1, handle, &2))
    end)
  end

  defp sign_approval(assertion, handle, bounds) do
    with {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :action_approval),
         :ok <- accept_approval_key(snapshot.public_key),
         do: produce_content(assertion, snapshot, bounds)
  end

  defp produce_content(assertion, snapshot, bounds) do
    ContentSigner.produce(
      assertion,
      snapshot,
      bounds,
      :eddsa,
      &Custody.sign(snapshot, &1),
      &verify_signature/3
    )
  end

  defp accept_approval_key(public_key) do
    if Ed25519.torsion_free?(public_key), do: :ok, else: {:error, :invalid_key_handle}
  end

  # The signing tail of every Ed25519 compact: custody signs, the wrong-key guard verifies
  # against the snapshot's public key, and the protocol package assembles under the same
  # bounds its producer used. A signature that does not verify is :signing_failed.
  def sign_and_assemble(snapshot, signing_input, bounds, assembler) do
    with {:ok, signature} <- Custody.sign(snapshot, signing_input.message),
         :ok <- verify_signature(signing_input.message, signature, snapshot.public_key),
         do: produced(assembler.(signing_input, signature, bounds))
  end

  # The protocol's strict verification rule, so a signature this library returns is one every
  # conforming verifier accepts.
  def verify_signature(message, signature, public_key)
      when is_binary(message) and is_binary(signature) and is_binary(public_key) do
    if Ed25519.verify_strict(message, signature, public_key),
      do: :ok,
      else: {:error, :signing_failed}
  end

  def verify_signature(_message, _signature, _public_key), do: {:error, :signing_failed}

  # The protocol package's refusal, as this library's closed error.
  def produced({:ok, value}), do: {:ok, value}
  def produced({:error, :invalid}), do: {:error, {:producer_error, :invalid}}

  # Options at the boundary, before any callback. A malformed :role_attestation value keeps
  # its own closed error.
  def normalize_opts(opts, input_error, object) do
    case Options.normalize(opts, Options.schema(object)) do
      {:ok, opts} -> {:ok, opts}
      {:error, :role_attestation} -> {:error, :invalid_role_attestation}
      {:error, _option} -> {:error, input_error}
    end
  end

  # The optional issuer-role gate (`bap-role-attestation/1`), before the producer and before
  # `sign/3`. The caller supplies the attestation and the attestor key it trusts. The subject
  # is always the handle's key snapshot, so a handle cannot present another key's
  # attestation. The protocol checks the signature, the subject, self-attestation and the
  # validity window; this gate adds that the attested role is "issuer".
  def role_attestation_gate(%{role_attestation: attestation}, snapshot, bounds) do
    expected = %RoleAttestation.ExpectedAttestation{
      attestor: attestation.attestor,
      subject_key_id: snapshot.key_id,
      subject_public_key: snapshot.public_key,
      now: Map.get(attestation, :now, System.system_time(:second)),
      bounds: bounds
    }

    case RoleAttestation.verify_attestation(attestation.compact, expected) do
      {:ok, %RoleAttestation.AttestationFacts{role: "issuer"}} -> :ok
      _refused -> {:error, :invalid_role_attestation}
    end
  end

  def role_attestation_gate(_opts, _snapshot, _bounds), do: :ok

  defp validate_grant_for_proof(grant, public_key, issued_at) do
    with {:ok, thumbprint} <- BoundedAuthorityReportAdapter.public_key_thumbprint(public_key),
         true <- thumbprint == grant.holder_thumbprint do
      if grant.not_before <= issued_at and issued_at < grant.expires_at,
        do: :ok,
        else: {:error, :grant_window_mismatch}
    else
      false -> {:error, :holder_key_mismatch}
      {:error, :invalid} -> {:error, :invalid_key_handle}
    end
  end

  # The grant must name the proof's operation, and the cast arguments must satisfy that
  # operation's selectors, before custody signs. The verifier repeats both checks.
  defp validate_operation_for_proof(grant, report, bounds, protocol) do
    case Enum.filter(grant.operations, &(&1.name == report.operation)) do
      [operation] ->
        case match_selectors(protocol, operation.selectors, report.cast_arguments, bounds) do
          :ok -> :ok
          {:error, :invalid} -> {:error, :selector_mismatch}
        end

      _absent ->
        {:error, :operation_mismatch}
    end
  end

  defp match_selectors(V1, selectors, arguments, bounds),
    do: V1.Selector.match_all(selectors, arguments, bounds)

  defp match_selectors(V2, selectors, arguments, bounds),
    do: V2.Selector.match_all(selectors, arguments, bounds)

  defp validate_report(report, protocol) when is_map(report) do
    with {:ok, compact} <- required_binary(report, :grant_compact),
         {:ok, grant} <- decode_report_grant(compact, protocol),
         {:ok, operation} <- required_binary(report, :operation),
         {:ok, method} <- required_binary(report, :method),
         {:ok, target_uri} <- required_binary(report, :target_uri),
         {:ok, invocation_id} <- required_binary(report, :invocation_id),
         cast_arguments = Map.get(report, :cast_arguments),
         :ok <- validate_cast_arguments(cast_arguments),
         nonce = Map.get(report, :nonce),
         :ok <- validate_nonce(nonce) do
      {:ok,
       %{
         grant_compact: compact,
         operation: operation,
         method: method,
         target_uri: target_uri,
         invocation_id: invocation_id,
         cast_arguments: cast_arguments,
         nonce: nonce
       }, grant}
    end
  end

  defp validate_report(_report, _protocol), do: {:error, :invalid_report}

  defp decode_report_grant(compact, V1), do: decode_grant(compact, [V1])
  defp decode_report_grant(compact, V2), do: decode_grant(compact, [V2, OfflineGrant, Delegation])

  # The first decoder that accepts the grant. Offline and delegated decoders wrap the grant
  # with their own fields.
  def decode_grant(compact, decoders) do
    Enum.find_value(decoders, {:error, :invalid_report}, fn decoder ->
      case decoder.decode_grant(compact, %{}) do
        {:ok, %{grant: grant}} -> {:ok, grant}
        {:ok, grant} -> {:ok, grant}
        {:error, :invalid} -> nil
      end
    end)
  end

  def required_binary(report, key) do
    case Map.fetch(report, key) do
      {:ok, value} when is_binary(value) -> {:ok, value}
      _ -> {:error, :invalid_report}
    end
  end

  def validate_cast_arguments(nil), do: {:error, :invalid_report}
  def validate_cast_arguments(_value), do: :ok

  def validate_nonce(nonce) when is_nil(nonce) or is_binary(nonce), do: :ok
  def validate_nonce(_nonce), do: {:error, :invalid_report}

  def require_non_empty_nonce(nonce) when is_binary(nonce) and byte_size(nonce) > 0, do: :ok
  def require_non_empty_nonce(_nonce), do: {:error, :invalid_report}

  # The loopback profile's replay defense needs the listener's challenge.
  defp validate_purpose_nonce(:loopback_proof, nonce), do: require_non_empty_nonce(nonce)
  defp validate_purpose_nonce(:holder_proof, _nonce), do: :ok

  defp build_proof(report, public_key, opts, issued_at, protocol) do
    struct!(proof_module(protocol), %{
      holder_public_key: public_key,
      proof_id: proof_id(opts),
      method: report.method,
      target_uri: report.target_uri,
      issued_at: issued_at,
      nonce: report.nonce,
      invocation_id: report.invocation_id,
      operation: report.operation,
      grant_compact: report.grant_compact,
      cast_arguments: report.cast_arguments
    })
  end

  defp proof_module(V1), do: V1.Proof
  defp proof_module(V2), do: V2.Proof
  defp grant_module(V1), do: V1.Grant
  defp grant_module(V2), do: V2.Grant

  # Each builder checks presence and basic shape. The protocol's producer checks the values:
  # identifier grammar, digest widths, windows and limits. Key identity comes from the
  # snapshot, never from the input.
  defp build_anchor(input, snapshot, anchored_at) when is_map(input) do
    sequence = Map.get(input, :sequence)

    if typed?(input, [:anchor_id, :chain_id, :chain_hash], []) and is_integer(sequence) and
         sequence >= 0 do
      {:ok,
       %V1.BoundaryAnchor{
         anchor_id: input.anchor_id,
         anchored_at: anchored_at,
         chain_id: input.chain_id,
         sequence: sequence,
         chain_hash: input.chain_hash,
         key_id: snapshot.key_id,
         public_key: snapshot.public_key
       }}
    else
      {:error, :invalid_anchor}
    end
  end

  defp build_anchor(_input, _snapshot, _anchored_at), do: {:error, :invalid_anchor}

  @grant_binaries [:issuer, :grant_id, :holder_thumbprint]
  @grant_integers [:issued_at, :not_before, :expires_at]
  @grant_members @grant_binaries ++ @grant_integers ++ [:audiences, :operations]

  def grant_members, do: @grant_members

  defp build_grant(input, key_id, protocol) when is_map(input) do
    operations = Map.get(input, :operations)

    if typed?(input, @grant_binaries, @grant_integers) and
         string_list?(Map.get(input, :audiences)) and input.audiences != [] and
         is_list(operations) and operations != [] do
      {:ok,
       struct!(
         grant_module(protocol),
         input |> Map.take(@grant_members) |> Map.put(:key_id, key_id)
       )}
    else
      {:error, :invalid_grant}
    end
  end

  defp build_grant(_input, _key_id, _protocol), do: {:error, :invalid_grant}

  defp build_key_transition(input, snapshot) when is_map(input) do
    if typed?(input, [:transition_id, :chain_id, :next_key_id, :next_public_key], [:effective_at]) and
         byte_size(input.next_public_key) == 32 do
      {:ok,
       %V1.KeyTransition{
         transition_id: input.transition_id,
         chain_id: input.chain_id,
         effective_at: input.effective_at,
         current_key_id: snapshot.key_id,
         current_public_key: snapshot.public_key,
         next_key_id: input.next_key_id,
         next_public_key: input.next_public_key
       }}
    else
      {:error, :invalid_transition}
    end
  end

  defp build_key_transition(_input, _snapshot), do: {:error, :invalid_transition}

  def typed?(input, binaries, integers) do
    Enum.all?(binaries, &is_binary(Map.get(input, &1))) and
      Enum.all?(integers, &is_integer(Map.get(input, &1)))
  end

  def string_list?(value), do: proper_list?(value) and Enum.all?(value, &is_binary/1)

  # An improper list passes is_list/1 and raises inside Enum, so lists are walked first.
  def proper_list?([]), do: true
  def proper_list?([_head | rest]), do: proper_list?(rest)
  def proper_list?(_other), do: false

  def proof_id(opts), do: Map.get_lazy(opts, :proof_id, &generate_uuid/0)

  # A UUID v4 (RFC 9562) as the default proof `jti`.
  defp generate_uuid do
    <<head::binary-size(6), version, seventh, variant, tail::binary-size(7)>> =
      :crypto.strong_rand_bytes(16)

    <<a::binary-size(8), b::binary-size(4), c::binary-size(4), d::binary-size(4), e::binary>> =
      Base.encode16(
        <<head::binary, (version &&& 0x0F) ||| 0x40, seventh, (variant &&& 0x3F) ||| 0x80,
          tail::binary>>,
        case: :lower
      )

    Enum.join([a, b, c, d, e], "-")
  end
end

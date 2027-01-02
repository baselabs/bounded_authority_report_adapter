defmodule BoundedAuthorityReportAdapter.ProfileSigner do
  @moduledoc false
  # Signs the Ed25519 objects of the protocol's application, delegation, budget and response
  # profiles. Each function checks the input's shape before any key callback, takes key
  # identity only from the handle's snapshot, and finishes in Ed25519Signer's signing tail.
  # The public functions, documentation and types are in BoundedAuthorityReportAdapter.

  import BoundedAuthorityReportAdapter.Ed25519Signer,
    only: [
      decode_grant: 2,
      grant_members: 0,
      normalize_opts: 3,
      produced: 1,
      proof_id: 1,
      proper_list?: 1,
      require_non_empty_nonce: 1,
      required_binary: 2,
      sign_and_assemble: 4,
      string_list?: 1,
      typed?: 3,
      validate_cast_arguments: 1,
      validate_nonce: 1,
      verify_signature: 3
    ]

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer
  alias BoundedAuthorityProtocol.BudgetAssertion
  alias BoundedAuthorityProtocol.BudgetWindow.V1, as: BudgetWindow
  alias BoundedAuthorityProtocol.Delegation
  alias BoundedAuthorityProtocol.OfflineGrant
  alias BoundedAuthorityProtocol.QueryProjection
  alias BoundedAuthorityProtocol.SessionBounds
  alias BoundedAuthorityProtocol.SignedResponse.V1, as: SignedResponse
  alias BoundedAuthorityProtocol.V1.Jcs
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.RoleAttestationGate
  alias BoundedAuthorityReportAdapter.Telemetry

  @query_artifact_format "io.bounded-authority/query-projection"
  @last_timestamp 253_402_300_799

  def offline_grant(input, handle, opts) do
    Telemetry.sign_span(:offline_grant, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_grant, :grant),
           :ok <- validate_offline_grant(input),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :offline_grant),
           :ok <- RoleAttestationGate.verify(opts, snapshot, bounds, :ed25519),
           grant = struct!(OfflineGrant.Grant, Map.put(input, :key_id, snapshot.key_id)),
           {:ok, signing_input} <- produced(OfflineGrant.grant_signing_input(grant, bounds)),
           {:ok, compact} <-
             sign_and_assemble(snapshot, signing_input, bounds, &OfflineGrant.assemble_compact/3) do
        {:ok, %{grant: compact}}
      end
    end)
  end

  def delegated_grant(input, handle, opts) do
    Telemetry.sign_span(:delegated_grant, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_grant, :delegated_grant),
           :ok <- validate_delegated_grant(input),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :delegated_grant),
           grant =
             struct!(Delegation.Grant, Map.put(input, :signer_public_key, snapshot.public_key)),
           {:ok, signing_input} <- produced(Delegation.grant_signing_input(grant, bounds)),
           {:ok, compact} <-
             sign_and_assemble(snapshot, signing_input, bounds, &Delegation.assemble_compact/3) do
        {:ok, %{grant: compact}}
      end
    end)
  end

  def budget_assertion(input, handle, opts) do
    Telemetry.sign_span(:budget_assertion, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_budget_assertion, :budget),
           :ok <- validate_budget_assertion(input),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :budget_assertion),
           :ok <- RoleAttestationGate.verify(opts, snapshot, bounds, :ed25519),
           assertion =
             struct!(BudgetAssertion.Assertion, Map.put(input, :key_id, snapshot.key_id)),
           {:ok, signing_input} <- produced(BudgetAssertion.signing_input(assertion, bounds)),
           {:ok, compact} <-
             sign_and_assemble(
               snapshot,
               signing_input,
               bounds,
               &BudgetAssertion.assemble_compact/3
             ) do
        {:ok, %{budget_assertion: compact}}
      end
    end)
  end

  def budget_window(input, handle, opts) do
    Telemetry.sign_span(:budget_window, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_budget_window, :budget),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :budget_window),
           :ok <- RoleAttestationGate.verify(opts, snapshot, bounds, :ed25519),
           {:ok, attestation} <- build_budget_window(input, snapshot.key_id),
           {:ok, signing_input} <-
             produced(BudgetWindow.attestation_signing_input(attestation, bounds)),
           {:ok, compact} <-
             sign_and_assemble(snapshot, signing_input, bounds, &BudgetWindow.assemble_compact/3) do
        {:ok, %{budget_window: compact}}
      end
    end)
  end

  def signed_response(input, handle, opts) do
    Telemetry.sign_span(:signed_response, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_signed_response, :signed_response),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :signed_response),
           {:ok, response} <- build_signed_response(input, snapshot.key_id),
           {:ok, signing_input} <-
             produced(SignedResponse.response_signing_input(response, bounds)),
           {:ok, compact} <-
             sign_and_assemble(
               snapshot,
               signing_input,
               bounds,
               &SignedResponse.assemble_compact/3
             ) do
        {:ok, %{signed_response: compact}}
      end
    end)
  end

  def detached_artifact(input, handle, opts) do
    Telemetry.sign_span(:detached_artifact, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_report, :report),
           {:ok, fields} <- validate_artifact(input) do
        sign_artifact(fields, handle, opts)
      end
    end)
  end

  # The artifact is projected, encoded and digested before the key is resolved, so a query
  # the protocol refuses never reaches custody.
  def query_projection(input, handle, opts) do
    Telemetry.sign_span(:query_projection, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_report, :report),
           :ok <- validate_query_projection(input),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, arguments} <- produced(QueryProjection.project(input.query, bounds)),
           {:ok, artifact} <- produced(QueryProjection.artifact(arguments, bounds)),
           {:ok, digest} <- produced(DetachedArtifact.artifact_digest(artifact, bounds)),
           fields = %{
             grant_compact: input.grant_compact,
             invocation_id: input.invocation_id,
             operation: input.operation,
             nonce: Map.get(input, :nonce),
             cast_arguments: arguments,
             artifact_digest: digest,
             artifact_format: @query_artifact_format
           },
           {:ok, envelope} <- sign_artifact(fields, handle, opts) do
        {:ok, Map.put(envelope, :artifact, artifact)}
      end
    end)
  end

  defp sign_artifact(fields, handle, opts) do
    bounds = Map.get(opts, :bounds, %{})

    with {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :artifact_proof),
         proof =
           struct!(
             DetachedArtifact.Proof,
             Map.merge(fields, %{
               holder_public_key: snapshot.public_key,
               issued_at: issued_at(opts),
               proof_id: proof_id(opts)
             })
           ),
         {:ok, signing_input} <- produced(DetachedArtifact.proof_signing_input(proof, bounds)),
         {:ok, compact} <-
           sign_and_assemble(
             snapshot,
             signing_input,
             bounds,
             &DetachedArtifact.assemble_compact/3
           ) do
      {:ok, %{grant: fields.grant_compact, proof: compact}}
    end
  end

  def permission_answer(input, handle, opts) do
    Telemetry.sign_span(:permission_answer, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_report, :timed),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, input} <- validate_permission_answer(input, bounds),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :permission_answer_proof),
           proof =
             struct!(
               PermissionAnswer.Proof,
               Map.merge(input, %{
                 holder_public_key: snapshot.public_key,
                 issued_at: issued_at(opts)
               })
             ),
           {:ok, signing_input} <- produced(PermissionAnswer.proof_signing_input(proof, bounds)),
           {:ok, compact} <-
             sign_and_assemble(
               snapshot,
               signing_input,
               bounds,
               &PermissionAnswer.assemble_compact/3
             ) do
        {:ok,
         %{grant: input.grant_compact, proof: compact, selected_option: input.selected_option}}
      end
    end)
  end

  @session_intent [
    :working_directory,
    :roots,
    :tool_servers,
    :bounds_digest,
    :statement_digest
  ]

  def session_proof(input, handle, opts) do
    Telemetry.sign_span(:session_proof, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_report, :report),
           :ok <- validate_session_proof(input),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :holder_proof),
           proof = %SessionBounds.SessionProof{
             holder_public_key: snapshot.public_key,
             grant_compact: input.grant_compact,
             proof_id: proof_id(opts),
             issued_at: issued_at(opts),
             invocation_id: input.invocation_id,
             nonce: input.nonce,
             target_uri: input.target_uri,
             intent: struct!(SessionBounds.SessionIntent, Map.take(input, @session_intent))
           },
           {:ok, signing_input} <-
             produced(SessionBounds.session_proof_signing_input(proof, bounds)),
           {:ok, compact} <-
             sign_and_assemble(snapshot, signing_input, bounds, &V2.assemble_compact/3) do
        {:ok, %{grant: input.grant_compact, proof: compact}}
      end
    end)
  end

  def enforcement_acknowledgment(input, handle, opts) do
    Telemetry.sign_span(:enforcement_acknowledgment, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_report, :timed),
           :ok <- validate_enforcement_acknowledgment(input),
           bounds = Map.get(opts, :bounds, %{}),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :enforcement_acknowledgment),
           acknowledgment =
             struct!(
               SessionBounds.EnforcementAcknowledgment,
               Map.merge(input, %{host_key_id: snapshot.key_id, issued_at: issued_at(opts)})
             ),
           {:ok, signing_input} <-
             produced(
               SessionBounds.enforcement_acknowledgment_signing_input(acknowledgment, bounds)
             ),
           {:ok, compact} <-
             sign_and_assemble(
               snapshot,
               signing_input,
               bounds,
               &SessionBounds.assemble_enforcement_acknowledgment/3
             ) do
        {:ok, %{enforcement_acknowledgment: compact}}
      end
    end)
  end

  # A terminal receipt is an RFC 7797 signature entry inside the host's envelope, not a
  # compact JWS, so it is built here from the protocol's canonical JSON encoder.
  def terminal_receipt(input, handle, opts) do
    Telemetry.sign_span(:terminal_receipt, fn ->
      with {:ok, opts} <- normalize_opts(opts, :invalid_terminal_receipt, :terminal_receipt),
           :ok <- validate_terminal_receipt(input),
           time = issued_at(opts),
           :ok <- validate_receipt_time(time),
           {:ok, snapshot} <- Custody.snapshot(handle, :ed25519, :federation_envelope),
           {:ok, header, attributes, message} <-
             terminal_receipt_message(snapshot.key_id, input.content_digest, time),
           {:ok, signature} <- Custody.sign(snapshot, message),
           :ok <- verify_signature(message, signature, snapshot.public_key) do
        entry = [
          {"protected", header},
          {"signed_attributes", attributes},
          {"signature", {:string, Base.url_encode64(signature, padding: false)}}
        ]

        {:ok, %{signature: {:object, entry}}}
      end
    end)
  end

  defp terminal_receipt_message(key_id, digest, time) do
    header =
      {:object,
       [
         {"alg", {:string, "EdDSA"}},
         {"b64", {:boolean, false}},
         {"crit", {:array, [{:string, "b64"}]}},
         {"kid", {:string, key_id}}
       ]}

    attributes =
      {:object,
       [
         {"algorithm", {:string, "Ed25519"}},
         {"content_digest", {:string, digest}},
         {"created_at", {:string, DateTime.to_iso8601(DateTime.from_unix!(time))}},
         {"key_id", {:string, key_id}},
         {"purpose", {:string, "federation-envelope"}}
       ]}

    with true <- String.valid?(key_id) and not String.contains?(key_id, "."),
         {:ok, protected} <- Jcs.encode(header, %{}),
         {:ok, payload} <- Jcs.encode(attributes, %{}) do
      {:ok, header, attributes, Base.url_encode64(protected, padding: false) <> "." <> payload}
    else
      _ -> {:error, :invalid_key_handle}
    end
  end

  defp issued_at(opts), do: Map.get(opts, :issued_at, System.system_time(:second))

  defp validate_offline_grant(input) do
    if closed?(input, grant_members() ++ [:limits]) and grant_types?(input) and
         is_struct(input.limits, OfflineGrant.Limits),
       do: :ok,
       else: {:error, :invalid_grant}
  end

  defp validate_delegated_grant(input) do
    if closed?(input, grant_members() ++ [:parent_compact, :depth, :offline]) and
         grant_types?(input) and typed?(input, [:parent_compact], [:depth]) and
         (is_nil(input.offline) or is_struct(input.offline, OfflineGrant.Limits)),
       do: :ok,
       else: {:error, :invalid_grant}
  end

  defp grant_types?(input) do
    typed?(
      input,
      [:issuer, :grant_id, :holder_thumbprint],
      [:issued_at, :not_before, :expires_at]
    ) and string_list?(input.audiences) and proper_list?(input.operations) and
      Enum.all?(input.operations, &is_struct(&1, V2.Operation))
  end

  @budget_assertion_binaries [:jti, :iss, :aud, :grant_digest, :currency]
  @budget_assertion_integers [:cap, :spent, :seq, :window_start, :window_end, :iat]

  defp validate_budget_assertion(input) do
    if closed?(input, @budget_assertion_binaries ++ @budget_assertion_integers) and
         typed?(input, @budget_assertion_binaries, @budget_assertion_integers),
       do: :ok,
       else: {:error, :invalid_budget_assertion}
  end

  @budget_window_binaries [:jti, :iss, :aud, :budget, :unit, :grant_digest]
  @budget_window_integers [:allot, :seq, :window_start, :window_end, :iat, :nbf, :exp]

  defp build_budget_window(input, key_id) when is_map(input) do
    if typed?(input, @budget_window_binaries, @budget_window_integers) do
      fields = Map.take(input, @budget_window_binaries ++ @budget_window_integers)
      {:ok, struct!(BudgetWindow.BudgetWindow, Map.put(fields, :attestor_key_id, key_id))}
    else
      {:error, :invalid_budget_window}
    end
  end

  defp build_budget_window(_input, _key_id), do: {:error, :invalid_budget_window}

  @response_binaries [:iss, :aud, :request_digest, :content, :context_digest]
  @response_integers [:iat, :status]

  # The protocol computes the body digest from the content itself.
  defp build_signed_response(input, key_id) when is_map(input) do
    if typed?(input, @response_binaries, @response_integers) and
         string_list?(Map.get(input, :provenance)) do
      fields = Map.take(input, @response_binaries ++ @response_integers ++ [:provenance])
      {:ok, struct!(SignedResponse.SignedResponse, Map.put(fields, :responder_key_id, key_id))}
    else
      {:error, :invalid_signed_response}
    end
  end

  defp build_signed_response(_input, _key_id), do: {:error, :invalid_signed_response}

  @artifact_binaries [
    :grant_compact,
    :invocation_id,
    :operation,
    :artifact_digest,
    :artifact_format
  ]

  defp validate_artifact(input) when is_map(input) do
    with {:ok, compact} <- required_binary(input, :grant_compact),
         {:ok, _grant} <- decode_grant(compact, [V2, OfflineGrant]),
         true <- typed?(input, @artifact_binaries, []),
         :ok <- validate_cast_arguments(Map.get(input, :cast_arguments)),
         :ok <- validate_nonce(Map.get(input, :nonce)) do
      {:ok,
       input
       |> Map.take([:cast_arguments, :nonce | @artifact_binaries])
       |> Map.put_new(:nonce, nil)}
    else
      _ -> {:error, :invalid_report}
    end
  end

  defp validate_artifact(_input), do: {:error, :invalid_report}

  defp validate_query_projection(input) do
    fields = [:grant_compact, :invocation_id, :operation]

    with true <- closed?(input, fields ++ [:query], [:nonce]),
         true <- typed?(input, fields, []),
         {:ok, _grant} <- decode_grant(input.grant_compact, [V2]),
         true <- is_struct(input.query, QueryProjection.NormalizedQuery),
         :ok <- validate_nonce(Map.get(input, :nonce)) do
      :ok
    else
      _ -> {:error, :invalid_report}
    end
  end

  defp validate_permission_answer(input, bounds) do
    fields = [:grant_compact, :proof_id, :invocation_id, :selected_option]

    with true <- closed?(input, fields ++ [:request], [:nonce]),
         true <- typed?(input, fields, []),
         {:ok, _grant} <- decode_grant(input.grant_compact, [V2]),
         :ok <- validate_nonce(Map.get(input, :nonce)),
         {:ok, request} <- permission_request(input.request, bounds) do
      {:ok, input |> Map.put(:request, request) |> Map.put_new(:nonce, nil)}
    else
      {:error, reason} -> {:error, reason}
      false -> {:error, :invalid_report}
    end
  end

  defp permission_request(input, bounds) do
    with true <- closed?(input, [:operation, :cast_arguments, :session_id]),
         true <- typed?(input, [:operation, :session_id], []),
         :ok <- validate_cast_arguments(input.cast_arguments),
         request = struct!(PermissionAnswer.Request, input),
         {:ok, _digest} <- produced(PermissionAnswer.request_digest(request, bounds)) do
      {:ok, request}
    end
  end

  defp validate_session_proof(input) do
    fields = [
      :grant_compact,
      :invocation_id,
      :target_uri,
      :working_directory,
      :bounds_digest,
      :statement_digest,
      :nonce
    ]

    with true <- closed?(input, fields ++ [:roots, :tool_servers]),
         true <- typed?(input, fields, []),
         true <- proper_list?(input.roots) and proper_list?(input.tool_servers),
         :ok <- require_non_empty_nonce(input.nonce),
         {:ok, _grant} <- decode_grant(input.grant_compact, [V2]) do
      :ok
    else
      _ -> {:error, :invalid_report}
    end
  end

  defp validate_enforcement_acknowledgment(input) do
    fields = [:bounds_digest, :statement_digest, :invocation_id, :session_id]

    if closed?(input, fields ++ [:mechanisms]) and typed?(input, fields, []) and
         proper_list?(input.mechanisms),
       do: :ok,
       else: {:error, :invalid_report}
  end

  defp validate_terminal_receipt(%{content_digest: "sha-256:" <> encoded} = input)
       when map_size(input) == 1 and byte_size(encoded) == 43 do
    with {:ok, <<_::256>> = digest} <- Base.url_decode64(encoded, padding: false),
         true <- digest != <<0::256>> and Base.url_encode64(digest, padding: false) == encoded do
      :ok
    else
      _ -> {:error, :invalid_terminal_receipt}
    end
  end

  defp validate_terminal_receipt(_input), do: {:error, :invalid_terminal_receipt}

  # RFC 3339 timestamps with a four-digit year.
  defp validate_receipt_time(time) when time in 0..@last_timestamp, do: :ok
  defp validate_receipt_time(_time), do: {:error, :invalid_terminal_receipt}

  # A plain map with every required member and nothing outside the listed ones.
  defp closed?(input, required, optional \\ []) do
    is_map(input) and not is_struct(input) and Enum.all?(required, &is_map_key(input, &1)) and
      Enum.all?(Map.keys(input), &(&1 in required or &1 in optional))
  end
end

defmodule BoundedAuthorityReportAdapter.Custody do
  @moduledoc """
  Classifies the exact message offered to a key custodian.

  A custodian must check both the purpose allowed for the immutable key version and
  the purpose derived from the message before performing any key operation. Purpose
  classification is independent of the signing entry point and of signature verification.
  """

  alias BoundedAuthorityProtocol.V1.Bounds
  alias BoundedAuthorityProtocol.V1.Json
  alias BoundedAuthorityProtocol.V3.EcJwk

  @typedoc "A signing purpose that custody may allow for a key version."
  @type purpose ::
          :holder_proof
          | :loopback_proof
          | :grant
          | :chain_anchor
          | :key_transition
          | :content_assertion
          | :action_approval
          | :offline_grant
          | :delegated_grant
          | :budget_window
          | :budget_assertion
          | :signed_response
          | :artifact_proof
          | :permission_answer_proof
          | :enforcement_acknowledgment
          | :federation_envelope
          | :diagnostic_probe

  @types %{
    "dpop+jwt" => :holder_proof,
    "ba+loopback-proof" => :loopback_proof,
    "ba+cap" => :grant,
    "ba+chain-anchor" => :chain_anchor,
    "ba+key-transition" => :key_transition,
    "ba+cap-offline" => :offline_grant,
    "ba+cap-delegated" => :delegated_grant,
    "ba+budget-window" => :budget_window,
    "ba+budget-assertion" => :budget_assertion,
    "ba+signed-response" => :signed_response,
    "ba+artifact-proof" => :artifact_proof,
    "ba+permission-answer-proof" => :permission_answer_proof,
    "ba+enforcement-acknowledgment" => :enforcement_acknowledgment
  }

  # The types contract-major 3 also signs. Every other type belongs to Ed25519 alone.
  @es256_types ["dpop+jwt", "ba+cap", "ba+chain-anchor", "ba+key-transition"]

  @purposes Map.values(@types) ++
              [:content_assertion, :action_approval, :federation_envelope, :diagnostic_probe]
  @content_types [{"EdDSA", "ba+content-assertion"}, {"ES256", "ba+content-assertion-es256"}]
  @approval_profile "bap-action-approval/1"
  @diagnostic_probe "bounded-authority-report-adapter doctor synthetic probe"
  @bounds Bounds.maximum()
  @max_message @bounds.compact_bytes
  @max_segment @bounds.encoded_segment_bytes

  @doc """
  Returns the fixed, dot-free message used by the doctor.

      iex> :binary.match(BoundedAuthorityReportAdapter.Custody.diagnostic_probe(), ".")
      :nomatch
  """
  @spec diagnostic_probe() :: binary()
  def diagnostic_probe, do: @diagnostic_probe

  @doc """
  Classifies a bounded signing input or the exact diagnostic probe.

      iex> alias BoundedAuthorityReportAdapter.Custody
      iex> Custody.purpose(Custody.diagnostic_probe())
      {:ok, :diagnostic_probe}
      iex> Custody.purpose("unknown")
      {:error, :unclassified}
  """
  @spec purpose(term()) :: {:ok, purpose()} | {:error, :unclassified}
  def purpose(@diagnostic_probe), do: {:ok, :diagnostic_probe}

  def purpose(message) when is_binary(message) and byte_size(message) <= @max_message do
    with [protected, payload] <- :binary.split(message, "."),
         {:ok, header} <- encoded_object(protected),
         {:ok, purpose} <- classify(header, payload) do
      {:ok, purpose}
    else
      _ -> {:error, :unclassified}
    end
  end

  def purpose(_message), do: {:error, :unclassified}

  defp classify(%{"alg" => {:string, alg}, "typ" => {:string, typ}} = header, payload)
       when alg in ["EdDSA", "ES256"] and not is_map_key(header, "b64") do
    with {:ok, claims} <- encoded_object(payload) do
      jws_purpose({alg, typ}, claims)
    end
  end

  # A federation envelope entry signs its canonical JSON payload unencoded (RFC 7797). Only
  # the exact purpose member classifies it; every other unencoded payload stays unclassified.
  defp classify(%{"alg" => {:string, "EdDSA"}, "b64" => {:boolean, false}}, payload) do
    with {:ok, {:object, attributes}} <- Json.decode(payload, @bounds),
         {"purpose", {:string, "federation-envelope"}} <-
           List.keyfind(attributes, "purpose", 0) do
      {:ok, :federation_envelope}
    end
  end

  defp classify(_header, _payload), do: {:error, :unclassified}

  defp jws_purpose(header, %{"profile" => {:string, @approval_profile}})
       when header in @content_types,
       do: {:ok, :action_approval}

  defp jws_purpose(header, %{"profile" => {:string, _profile}}) when header in @content_types,
    do: {:ok, :content_assertion}

  defp jws_purpose({"ES256", typ}, _claims) when typ not in @es256_types, do: :error
  defp jws_purpose({_alg, typ}, _claims), do: Map.fetch(@types, typ)

  defp encoded_object(encoded) when byte_size(encoded) <= @max_segment do
    with {:ok, bytes} <- Base.url_decode64(encoded, padding: false),
         ^encoded <- Base.url_encode64(bytes, padding: false),
         {:ok, {:object, members}} <- Json.decode(bytes, @bounds) do
      {:ok, Map.new(members)}
    end
  end

  defp encoded_object(_oversized), do: {:error, :unclassified}

  @doc false
  def action_approval_profile, do: @approval_profile

  @typedoc "Key identity, allowed and requested purposes, and immutable signing reference."
  @type snapshot :: %{
          module: module(),
          key_id: binary(),
          public_key: binary(),
          purposes: [purpose()],
          purpose: purpose() | nil,
          reference: term()
        }

  @doc false
  @spec snapshot(term(), :ed25519 | :p256 | :either, purpose() | nil) ::
          {:ok, snapshot()} | {:error, :invalid_key_handle}
  def snapshot(handle, suite, purpose \\ nil)

  def snapshot({module, handle}, suite, purpose) when is_atom(module) do
    with {:ok, {key_id, public_key, purposes, reference}}
         when is_binary(key_id) and byte_size(key_id) > 0 <-
           call(module, :key_snapshot, [handle]),
         true <- valid_purposes?(purposes, @purposes),
         true <- is_nil(purpose) or purpose in purposes,
         actual when actual != :invalid <- key_suite(public_key),
         true <- suite in [:either, actual] do
      {:ok,
       %{
         module: module,
         key_id: key_id,
         public_key: public_key,
         purposes: purposes,
         purpose: purpose,
         reference: reference
       }}
    else
      _ -> {:error, :invalid_key_handle}
    end
  end

  def snapshot(_handle, _suite, _purpose), do: {:error, :invalid_key_handle}

  defp valid_purposes?([], _available), do: true

  defp valid_purposes?([purpose | rest], available),
    do: purpose in available and valid_purposes?(rest, List.delete(available, purpose))

  defp valid_purposes?(_malformed, _available), do: false

  @doc false
  def key_suite(<<_::256>> = key) do
    if BoundedAuthorityProtocol.Ed25519.acceptable_public_key?(key), do: :ed25519, else: :invalid
  end

  def key_suite(<<4, _::512>> = key) do
    case EcJwk.encode_public(key, %{}) do
      {:ok, _jwk} -> :p256
      {:error, :invalid} -> :invalid
    end
  end

  def key_suite(_key), do: :invalid

  @doc false
  @spec sign(snapshot(), binary()) :: {:ok, <<_::512>>} | {:error, :signing_failed}
  def sign(%{purpose: expected, purposes: allowed} = snapshot, message) do
    with {:ok, ^expected} <- purpose(message),
         true <- expected in allowed,
         {:ok, <<_::512>> = signature} <- invoke(snapshot, expected, message) do
      {:ok, signature}
    else
      _ -> {:error, :signing_failed}
    end
  end

  @doc false
  def refuses_relabelled_probe?(snapshot) do
    real_purpose = Enum.find(snapshot.purposes, :holder_proof, &(&1 != :diagnostic_probe))

    :diagnostic_probe in snapshot.purposes and
      match?({:error, _}, invoke(snapshot, real_purpose, @diagnostic_probe))
  end

  defp invoke(%{module: module, reference: reference}, purpose, message),
    do: call(module, :sign, [purpose, message, reference])

  defp call(module, function, args) do
    apply(module, function, args)
  rescue
    _error -> :callback_failed
  catch
    _kind, _reason -> :callback_failed
  end
end

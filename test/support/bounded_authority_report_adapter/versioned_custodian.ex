defmodule BoundedAuthorityReportAdapter.VersionedCustodian do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.TestKeys

  @purposes ~w(holder_proof loopback_proof grant chain_anchor key_transition content_assertion
    action_approval offline_grant delegated_grant budget_window budget_assertion
    signed_response artifact_proof permission_answer_proof enforcement_acknowledgment
    federation_envelope diagnostic_probe)a

  def purposes, do: @purposes

  def start(key, purposes, opts \\ []) do
    rotation = Keyword.get(opts, :rotate)
    key = Map.put(key, :purposes, purposes)

    keys =
      case rotation do
        nil ->
          %{1 => key}

        _ ->
          {public, private} =
            case key.suite do
              :ed25519 -> :crypto.generate_key(:eddsa, :ed25519)
              :p256 -> :crypto.generate_key(:ecdh, :prime256v1)
            end

          %{1 => key, 2 => %{key | key_id: "rotated", public: public, private: private}}
      end

    {:ok, store} =
      Agent.start_link(fn -> %{keys: keys, current: 1, rotate: rotation, calls: []} end)

    store
  end

  def stop(store), do: Agent.stop(store)
  def calls(store), do: Agent.get(store, &Enum.reverse(&1.calls))

  @impl true
  def key_snapshot(store) do
    Agent.get_and_update(store, fn state ->
      version = state.current
      key = Map.fetch!(state.keys, version)

      rotated =
        case state.rotate do
          nil -> state
          :retain -> %{state | current: 2, rotate: nil}
          :retire -> %{state | current: 2, rotate: nil, keys: Map.delete(state.keys, version)}
        end

      result = {:ok, {key.key_id, key.public, key.purposes, {store, version}}}
      {result, %{rotated | calls: [:snapshot | state.calls]}}
    end)
  end

  @impl true
  def sign(purpose, message, {store, version}) do
    Agent.get_and_update(store, fn state ->
      with {:ok, key} <- Map.fetch(state.keys, version),
           true <- purpose in key.purposes,
           {:ok, ^purpose} <- Custody.purpose(message) do
        signature = signature(key, message)

        {{:ok, signature},
         %{state | calls: [{:sign, purpose, version, message, signature} | state.calls]}}
      else
        _ -> {{:error, :purpose_mismatch}, %{state | calls: [:refused | state.calls]}}
      end
    end)
  end

  defp signature(%{suite: :ed25519, private: private}, message),
    do: :crypto.sign(:eddsa, :none, message, [private, :ed25519])

  defp signature(%{suite: :p256, private: private}, message),
    do: TestKeys.ec_sign_raw_low_s(message, private)

  def verifies?(%{suite: :ed25519, public: public}, message, signature),
    do: BoundedAuthorityProtocol.Ed25519.verify_strict(message, signature, public)

  def verifies?(
        %{suite: :p256, public: public},
        message,
        <<r::unsigned-big-256, s::unsigned-big-256>>
      ) do
    der = :public_key.der_encode(:"ECDSA-Sig-Value", {:"ECDSA-Sig-Value", r, s})
    :crypto.verify(:ecdsa, :sha256, message, der, [public, :prime256v1])
  end
end

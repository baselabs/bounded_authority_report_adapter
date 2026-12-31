defmodule BoundedAuthorityReportAdapter.Keys.RawKey do
  @moduledoc """
  Test-only Ed25519 and P-256 holder custody with an immutable keypair.
  The raw private key lives in process memory for fixtures.
  """

  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.TestKeys

  @purposes [:holder_proof, :loopback_proof, :chain_anchor, :key_transition, :signed_response]

  @impl true
  def key_snapshot({public_key, _private_key} = keypair),
    do: {:ok, {"test-anchor-key-001", public_key, @purposes, keypair}}

  def key_snapshot(_handle), do: {:error, :invalid_handle}

  @impl true
  def sign(purpose, message, {public_key, private_key}) when purpose in @purposes do
    case Custody.purpose(message) do
      {:ok, ^purpose} ->
        case public_key do
          <<4, _::512>> -> {:ok, TestKeys.ec_sign_raw_low_s(message, private_key)}
          <<_::256>> -> {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
          _ -> {:error, :invalid_handle}
        end

      _ ->
        {:error, :purpose_mismatch}
    end
  end

  def sign(_purpose, _message, _reference), do: {:error, :purpose_mismatch}
end

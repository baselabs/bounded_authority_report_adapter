defmodule BoundedAuthorityReportAdapter.V3TestHandles do
  @moduledoc """
  Test-only EC key-handle modules for the v3 signing suite (ADR-0021's
  failure-modes matrix). Compiled in `:test` only, like every handle under
  `test/support/` (ADR-0014).

  The modules below are TOP-LEVEL (not nested under this wrapper): the
  house pattern `test_handles.ex` documents: handles defined inside a
  wrapper or at the bottom of a `_test.exs` file can stay unloaded in some
  `mix test` orderings, which makes the suites flaky.

  Each hostile handle isolates ONE producer-side failure class the v3 tail
  must close: high-S returns, DER-native returns, out-of-range scalars,
  off-curve and wrong-curve key material, right-width wrong-suite signatures,
  and the rotation race. `GrantIssuerECKeyHandle` is the issuer-role
  reference for `V3.sign_grant/3`; `CapturingECKeyHandle` captures the exact
  `sign/3` message and return for the differential-agreement and
  pass-through legs.
  """

  alias BoundedAuthorityReportAdapter.TestKeys

  @doc "The P-256 group order (the low-S boundary), for handle fixtures."
  def ec_n, do: TestKeys.ec_n()
end

defmodule HighSECKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.TestKeys

  @ec_n TestKeys.ec_n()
  @ec_half_n div(@ec_n, 2)

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) when is_binary(message) do
    raw = TestKeys.ec_sign_raw_low_s(message, private_key)
    <<r::binary-32, s::binary-32>> = raw
    si = :binary.decode_unsigned(s)
    s_bytes = if si > @ec_half_n, do: si, else: @ec_n - si
    {:ok, r <> pad32(s_bytes)}
  end

  def sign(_purpose, _message, _handle), do: {:error, :invalid_handle}

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}

  defp pad32(int) do
    bytes = :binary.encode_unsigned(int)
    String.duplicate(<<0>>, 32 - byte_size(bytes)) <> bytes
  end
end

defmodule DerReturnECKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) when is_binary(message) do
    {:ok, :crypto.sign(:ecdsa, :sha256, message, [private_key, :prime256v1])}
  end

  def sign(_purpose, _message, _handle), do: {:error, :invalid_handle}

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}
end

defmodule CraftedSignatureHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def sign(_purpose, _message, {_public_key, blob}), do: {:ok, blob}

  @impl true
  def key_snapshot({public_key, _blob} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}
end

defmodule OffCurveKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @off_curve <<4>> <> String.duplicate(<<0xFF>>, 64)

  @impl true
  def sign(_purpose, _message, _handle), do: {:error, :unused}

  @impl true
  def key_snapshot(reference),
    do: {:ok, {"fixture-key", @off_curve, [:holder_proof, :loopback_proof], reference}}
end

defmodule WrongCurveKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  {secp_pub, _} = :crypto.generate_key(:ecdh, :secp256k1, <<3::256>>)
  @secp_pub secp_pub

  @impl true
  def sign(_purpose, _message, _handle), do: {:error, :unused}

  @impl true
  def key_snapshot(reference),
    do: {:ok, {"fixture-key", @secp_pub, [:holder_proof, :loopback_proof], reference}}
end

defmodule WrongSuiteHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def sign(_purpose, message, {_public_key, ed_private_key}) do
    {:ok, :crypto.sign(:eddsa, :none, message, [ed_private_key, :ed25519])}
  end

  @impl true
  def key_snapshot({public_key, _ed_private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}
end

defmodule WrongKeyECHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.TestKeys

  @impl true
  def sign(_purpose, message, _handle) do
    {_other_pub, other_priv} = TestKeys.ec_keypair(<<99::256>>)
    {:ok, TestKeys.ec_sign_raw_low_s(message, other_priv)}
  end

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}
end

defmodule GrantIssuerECKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.TestKeys

  @issuer_kid "issuer-2026-09"

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {@issuer_kid, public_key, [:grant], reference}}

  @impl true
  def sign(_purpose, message, {_public_key, private_key}),
    do: {:ok, TestKeys.ec_sign_raw_low_s(message, private_key)}

  def issuer_kid, do: @issuer_kid
end

defmodule GrantHolderECKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.TestKeys

  @key {__MODULE__, :sign_count}

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"holder-v3-test", public_key, [:holder_proof], reference}}

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) do
    Process.put(@key, (Process.get(@key) || 0) + 1)
    {:ok, TestKeys.ec_sign_raw_low_s(message, private_key)}
  end

  def sign_call_count, do: Process.get(@key) || 0
end

defmodule CapturingECKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.TestKeys

  @message_key {__MODULE__, :message}
  @signature_key {__MODULE__, :signature}

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) do
    signature = TestKeys.ec_sign_raw_low_s(message, private_key)
    Process.put(@message_key, message)
    Process.put(@signature_key, signature)
    {:ok, signature}
  end

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}

  def captured_message, do: Process.get(@message_key)
  def captured_signature, do: Process.get(@signature_key)
end

defmodule EdSnapshotIssuerHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @key {__MODULE__, :sign_count}

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"issuer-2026-09", public_key, [:grant], reference}}

  @impl true
  def sign(_purpose, _message, _handle) do
    Process.put(@key, (Process.get(@key) || 0) + 1)
    {:error, :must_not_be_called}
  end

  def sign_call_count, do: Process.get(@key) || 0
end

defmodule ECSnapshotIssuerHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"issuer-2026-07", public_key, [:grant], reference}}

  @impl true
  def sign(_purpose, _message, _handle), do: {:error, :must_not_be_called}
end

defmodule OffCurveIssuerKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @off_curve <<4>> <> String.duplicate(<<0xFF>>, 64)
  @key {__MODULE__, :sign_count}

  @impl true
  def key_snapshot(reference), do: {:ok, {"issuer-2026-09", @off_curve, [:grant], reference}}

  @impl true
  def sign(_purpose, _message, _handle) do
    Process.put(@key, (Process.get(@key) || 0) + 1)
    {:error, :must_not_be_called}
  end

  def sign_call_count, do: Process.get(@key) || 0
end

defmodule WrongCurveIssuerKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  {secp_pub, _} = :crypto.generate_key(:ecdh, :secp256k1, <<4::256>>)
  @secp_pub secp_pub

  @impl true
  def key_snapshot(reference), do: {:ok, {"issuer-2026-09", @secp_pub, [:grant], reference}}
  @impl true
  def sign(_purpose, _message, _handle), do: {:error, :must_not_be_called}
end

defmodule OffCurveKeyIdentityHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @off_curve <<4>> <> String.duplicate(<<0xEE>>, 64)

  @impl true
  def key_snapshot(reference),
    do: {:ok, {"bad-anchor-key", @off_curve, [:chain_anchor], reference}}

  @impl true
  def sign(_purpose, _message, _handle), do: {:error, :must_not_be_called}
end

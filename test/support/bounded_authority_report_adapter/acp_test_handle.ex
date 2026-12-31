defmodule BoundedAuthorityReportAdapter.AcpTestHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.StrictEd25519Handles.NonceZero

  @order 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED

  def child_spec({purposes, id, suite}) do
    Supervisor.child_spec(
      {Agent,
       fn ->
         {public, private} = generate(suite)
         {other_public, other_private} = generate(suite)

         %{
           purposes: purposes,
           version: 1,
           id: id,
           suite: suite,
           public: public,
           private: private,
           other_public: other_public,
           other_private: other_private,
           mode: :honest,
           calls: [],
           last_message: nil,
           last_signature: nil
         }
       end},
      id: make_ref()
    )
  end

  def mode(pid, mode), do: Agent.update(pid, &Map.put(&1, :mode, mode))
  def calls(pid), do: Agent.get(pid, &Enum.reverse(&1.calls))
  def clear_calls(pid), do: Agent.update(pid, &Map.put(&1, :calls, []))
  def message_matches?(pid, message), do: Agent.get(pid, &(&1.last_message == message))

  def signature_matches?(pid, message, signature) do
    Agent.get(pid, fn state ->
      actual = :crypto.sign(:eddsa, :none, message, [state.private, :ed25519])
      actual == signature and state.last_signature == signature
    end)
  end

  def fixture_public_key(pid), do: Agent.get(pid, &{:ok, &1.public})

  @impl true
  def key_snapshot(pid) do
    callback(pid, :key_snapshot)

    Agent.get_and_update(pid, fn state ->
      id = if state.mode == :empty_id, do: "", else: state.id
      snapshot = {id, public_result(state), state.purposes, {pid, state.version}}
      {{:ok, snapshot}, rotate_after_snapshot(state)}
    end)
  end

  @impl true
  def sign(purpose, message, {pid, version}) do
    callback(pid, :sign)

    Agent.get_and_update(pid, fn state ->
      if state.version == version and purpose in state.purposes and
           Custody.purpose(message) == {:ok, purpose} do
        sign_fixture_bytes(message, state)
      else
        {{:error, :purpose_or_version_mismatch}, state}
      end
    end)
  end

  # Produces adversarial verifier fixtures outside the adapter's custody interface.
  def fixture_signature(message, pid) do
    Agent.get_and_update(pid, &sign_fixture_bytes(message, &1))
  end

  defp sign_fixture_bytes(message, state) do
    private = if state.mode == :wrong_key, do: state.other_private, else: state.private
    signature = signature(message, private, state)
    result = alter_signature(signature, state.mode)
    {result, %{state | last_message: message, last_signature: signature}}
  end

  defp callback(pid, name) do
    mode = Agent.get_and_update(pid, &{&1.mode, %{&1 | calls: [name | &1.calls]}})

    case mode do
      {:raise, ^name} -> raise "callback failure"
      {:throw, ^name} -> throw(:callback_failure)
      {:exit, ^name} -> exit(:callback_failure)
      _ -> :ok
    end
  end

  defp public_result(%{mode: :short_key}), do: <<0>>
  defp public_result(%{mode: :weak_key}), do: <<1, 0::248>>
  defp public_result(state), do: state.public

  defp rotate_after_snapshot(%{mode: :rotate} = state),
    do: %{
      state
      | public: state.other_public,
        private: state.other_private,
        mode: :honest,
        version: state.version + 1
    }

  defp rotate_after_snapshot(state), do: state

  defp signature(message, private, %{mode: :nonce_zero}) do
    {:ok, signature} = NonceZero.fixture_signature(message, private)
    signature
  end

  defp signature(message, private, %{suite: :ed25519}),
    do: :crypto.sign(:eddsa, :none, message, [private, :ed25519])

  defp signature(message, private, %{suite: :p256}) do
    der = :crypto.sign(:ecdsa, :sha256, message, [private, :prime256v1])

    <<0x30, _length, 0x02, r_size, r::binary-size(r_size), 0x02, s_size, s::binary-size(s_size)>> =
      der

    <<:binary.decode_unsigned(r)::unsigned-big-256, :binary.decode_unsigned(s)::unsigned-big-256>>
  end

  defp alter_signature(signature, :short_signature), do: {:ok, binary_part(signature, 0, 63)}
  defp alter_signature(signature, :encoded_signature), do: {:ok, Base.encode64(signature)}
  defp alter_signature(signature, :list_signature), do: {:ok, :binary.bin_to_list(signature)}
  defp alter_signature(_signature, :sign_error), do: {:error, :custody_failure}

  defp alter_signature(<<r::binary-size(32), s::little-size(256)>>, :noncanonical_scalar),
    do: {:ok, r <> <<s + @order::little-size(256)>>}

  defp alter_signature(signature, _mode), do: {:ok, signature}

  defp generate(:ed25519), do: :crypto.generate_key(:eddsa, :ed25519)
  defp generate(:p256), do: :crypto.generate_key(:ecdh, :prime256v1)
end

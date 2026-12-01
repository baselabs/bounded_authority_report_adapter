defmodule EdgeAgent.Handle do
  @moduledoc """
  Local demonstration custody. A process owns one immutable Ed25519 key version
  for the duration of a signing call. The handle and signing reference are its PID.
  """

  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.Custody

  @doc "Holds one demo key version during a synchronous callback."
  def with_key(key_id, {public, private}, purposes, fun) do
    {:ok, store} = Agent.start_link(fn -> {key_id, public, purposes, private} end)

    try do
      fun.({__MODULE__, store})
    after
      Agent.stop(store)
    end
  end

  @impl true
  def key_snapshot(store) do
    Agent.get(store, fn {key_id, public, purposes, _private} ->
      {:ok, {key_id, public, purposes, store}}
    end)
  end

  @impl true
  def sign(purpose, message, store) do
    Agent.get(store, fn {_key_id, _public, allowed, private} ->
      with true <- purpose in allowed,
           {:ok, ^purpose} <- Custody.purpose(message) do
        {:ok, :crypto.sign(:eddsa, :none, message, [private, :ed25519])}
      else
        _ -> {:error, :purpose_mismatch}
      end
    end)
  end
end

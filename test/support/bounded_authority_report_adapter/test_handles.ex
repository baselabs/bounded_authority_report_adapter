defmodule BoundedAuthorityReportAdapter.TestHandles do
  @moduledoc """
  Test-only key-handle modules for the sign_report (RA1) + sign_anchor (RA4) suites.

  These live in `test/support/` (compiled in `:test` via `mix.exs`
  `elixirc_paths`) so they are always loaded when the tests run: defining
  them at the bottom of the `_test.exs` file left them unloaded at test time
  in some `mix test` orderings (function_exported? returned false even though
  the module compiled), which made the WrongKeyHandle test flake.

  """
end

defmodule CountingKeyHandle do
  @moduledoc "Counts sign/3 calls: the C1 tripwire (asserts exactly one signing call)."
  @behaviour BoundedAuthorityReportAdapter

  @key {__MODULE__, :sign_count}

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) do
    Process.put(@key, (Process.get(@key) || 0) + 1)
    {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
  end

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}

  def sign_call_count, do: Process.get(@key) || 0
end

defmodule CapturingKeyHandle do
  @moduledoc "Captures the message handed to sign/3: the no-canonical-bytes-fork tripwire."
  @behaviour BoundedAuthorityReportAdapter

  @key {__MODULE__, :message}

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) do
    Process.put(@key, message)
    {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
  end

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}

  def captured_message, do: Process.get(@key)
end

defmodule FailingKeyHandle do
  @moduledoc "A key-handle whose sign/3 always fails: exercises the :signing_failed path."
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def sign(_purpose, _message, _handle), do: {:error, :always_fails}

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}
end

defmodule BadContractHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  # The contract violation IS this fixture's purpose: suppress the dialyzer
  # callback mismatch for this one module, narrowly, so the dialyzer gate
  # stays zero-warning without weakening the fixture.
  @dialyzer {:nowarn_function, sign: 3}

  @impl true
  def sign(_purpose, _message, _handle), do: :ok

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}
end

defmodule ShortKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def sign(_purpose, _message, _handle), do: {:error, :unused}

  @impl true
  def key_snapshot(reference),
    do: {:ok, {"fixture-key", <<0::16>>, [:holder_proof, :loopback_proof], reference}}
end

defmodule ExitingKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def sign(_purpose, _message, _handle), do: exit(:simulated_hsm_timeout)

  @impl true
  def key_snapshot(_handle), do: exit(:simulated_hsm_timeout)
end

defmodule WrongKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"fixture-key", public_key, [:holder_proof, :loopback_proof], reference}}

  @impl true
  def sign(_purpose, message, _handle) do
    {_other_pub, other_priv} = :crypto.generate_key(:eddsa, :ed25519, <<99::256>>)
    {:ok, :crypto.sign(:eddsa, :none, message, [other_priv, :ed25519])}
  end
end

defmodule AnchorCapturingKeyHandle do
  @moduledoc false
  @key {__MODULE__, :message}

  def sign(_purpose, message, {_public_key, private_key}) do
    Process.put(@key, message)
    {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
  end

  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"test-anchor-key-001", public_key, [:chain_anchor], reference}}

  def captured_message, do: Process.get(@key)
end

defmodule AnchorWrongKeyHandle do
  @moduledoc false

  def sign(_purpose, message, _handle) do
    {_other_pub, other_priv} = :crypto.generate_key(:eddsa, :ed25519, <<77::256>>)
    {:ok, :crypto.sign(:eddsa, :none, message, [other_priv, :ed25519])}
  end

  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"test-anchor-key-001", public_key, [:chain_anchor], reference}}
end

defmodule AnchorExitingKeyHandle do
  @moduledoc false

  def sign(_purpose, _message, _handle), do: exit(:simulated_hsm_timeout)

  def key_snapshot(_handle), do: exit(:simulated_hsm_timeout)
end

defmodule AnchorFailingKeyHandle do
  @moduledoc false

  def sign(_purpose, _message, _handle), do: {:error, :always_fails}

  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"test-anchor-key-001", public_key, [:chain_anchor], reference}}
end

defmodule RacingKeyIdentityHandle do
  @moduledoc false
  def key_snapshot(pid) do
    Agent.get_and_update(pid, fn s ->
      {{:ok, {s.key_id, s.pub_a, [:chain_anchor], pid}}, %{s | rotated: true}}
    end)
  end

  def sign(_purpose, message, pid) do
    priv = Agent.get(pid, fn s -> if s.rotated, do: s.priv_b, else: s.priv_a end)
    {:ok, :crypto.sign(:eddsa, :none, message, [priv, :ed25519])}
  end
end

defmodule TransitionCapturingKeyHandle do
  @moduledoc false
  @key {__MODULE__, :message}

  def sign(_purpose, message, {_public_key, private_key}) do
    Process.put(@key, message)
    {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
  end

  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"test-anchor-key-001", public_key, [:key_transition], reference}}

  def captured_message, do: Process.get(@key)
end

defmodule TransitionWrongKeyHandle do
  @moduledoc false

  def sign(_purpose, message, _handle) do
    {_other_pub, other_priv} = :crypto.generate_key(:eddsa, :ed25519, <<88::256>>)
    {:ok, :crypto.sign(:eddsa, :none, message, [other_priv, :ed25519])}
  end

  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"test-anchor-key-001", public_key, [:key_transition], reference}}
end

defmodule TransitionExitingKeyHandle do
  @moduledoc false

  def sign(_purpose, _message, _handle), do: exit(:simulated_hsm_timeout)
  def key_snapshot(_handle), do: exit(:simulated_hsm_timeout)
end

defmodule TransitionRacingKeyIdentityHandle do
  @moduledoc false
  def key_snapshot(pid) do
    Agent.get_and_update(pid, fn s ->
      {{:ok, {s.key_id, s.pub_a, [:key_transition], pid}}, %{s | rotated: true}}
    end)
  end

  def sign(_purpose, message, pid) do
    priv = Agent.get(pid, fn s -> if s.rotated, do: s.priv_b, else: s.priv_a end)
    {:ok, :crypto.sign(:eddsa, :none, message, [priv, :ed25519])}
  end
end

defmodule GrantIssuerHandle do
  @moduledoc "Grant custody with the fixed issuer key id."
  @behaviour BoundedAuthorityReportAdapter

  @issuer_kid "issuer-2026-07"

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {@issuer_kid, public_key, [:grant], reference}}

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) do
    {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
  end

  def issuer_kid, do: @issuer_kid
end

defmodule GrantHolderCountingHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter
  @key {__MODULE__, :sign_count}

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"holder-test", public_key, [:holder_proof], reference}}

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) do
    Process.put(@key, (Process.get(@key) || 0) + 1)
    {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
  end

  def sign_call_count, do: Process.get(@key) || 0
end

defmodule GrantIssuerCountingHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter
  @key {__MODULE__, :sign_count}
  @issuer_kid "issuer-2026-07"

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {@issuer_kid, public_key, [:grant], reference}}

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) do
    Process.put(@key, (Process.get(@key) || 0) + 1)
    {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
  end

  def sign_call_count, do: Process.get(@key) || 0
end

defmodule GrantRolelessHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) do
    {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
  end

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"roleless-test", public_key, [:chain_anchor], reference}}

  # The key allows anchors only.
end

defmodule GrantCapturingKeyHandle do
  @moduledoc "Captures the sign/3 message: the no-canonical-bytes-fork tripwire for sign_grant."
  @behaviour BoundedAuthorityReportAdapter
  @key {__MODULE__, :message}

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"issuer-2026-07", public_key, [:grant], reference}}

  @impl true
  def sign(_purpose, message, {_public_key, private_key}) do
    Process.put(@key, message)
    {:ok, :crypto.sign(:eddsa, :none, message, [private_key, :ed25519])}
  end

  def captured_message, do: Process.get(@key)
end

defmodule GrantWrongKeyHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"issuer-2026-07", public_key, [:grant], reference}}

  @impl true
  def sign(_purpose, message, _handle) do
    {_other_pub, other_priv} = :crypto.generate_key(:eddsa, :ed25519, <<99::256>>)
    {:ok, :crypto.sign(:eddsa, :none, message, [other_priv, :ed25519])}
  end
end

defmodule GrantRacingIdentityHandle do
  @moduledoc false
  def key_snapshot(pid) do
    Agent.get_and_update(pid, fn s ->
      {{:ok, {s.kid, s.pub_a, [:grant], pid}}, %{s | rotated: true}}
    end)
  end

  def sign(_purpose, message, pid) do
    priv = Agent.get(pid, fn s -> if s.rotated, do: s.priv_b, else: s.priv_a end)
    {:ok, :crypto.sign(:eddsa, :none, message, [priv, :ed25519])}
  end
end

defmodule GrantExitingHandle do
  @moduledoc false
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def key_snapshot(_handle), do: exit(:simulated_hsm_timeout)

  @impl true
  def sign(_purpose, _message, _handle), do: exit(:simulated_hsm_timeout)
end

defmodule GrantFailingKeyHandle do
  @moduledoc "key_snapshot/1 succeeds; sign/3 -> {:error, _} -> :signing_failed."
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def key_snapshot({public_key, _private_key} = reference),
    do: {:ok, {"issuer-2026-07", public_key, [:grant], reference}}

  @impl true
  def sign(_purpose, _message, _handle), do: {:error, :always_fails}
end

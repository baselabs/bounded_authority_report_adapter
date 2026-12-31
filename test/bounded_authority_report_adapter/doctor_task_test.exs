defmodule BoundedAuthorityReportAdapter.DoctorTaskTest do
  use ExUnit.Case, async: false

  alias BoundedAuthorityReportAdapter.Custody
  alias BoundedAuthorityReportAdapter.TestKeys
  alias BoundedAuthorityReportAdapter.VersionedCustodian
  alias Mix.Tasks.BoundedAuthorityReportAdapter.Doctor

  defmodule NoCallbacks do
    @moduledoc false
  end

  defmodule LiveCliHandle do
    @moduledoc false
    @behaviour BoundedAuthorityReportAdapter

    @impl true
    defdelegate key_snapshot(reference), to: VersionedCustodian

    @impl true
    defdelegate sign(purpose, message, reference), to: VersionedCustodian
  end

  defmodule PermissiveCustodian do
    @moduledoc false
    @behaviour BoundedAuthorityReportAdapter

    @impl true
    def key_snapshot({public, private}),
      do: {:ok, {"permissive", public, [:holder_proof, :diagnostic_probe], private}}

    @impl true
    def sign(_purpose, message, private),
      do: {:ok, :crypto.sign(:eddsa, :none, message, [private, :ed25519])}
  end

  defmodule WrongKeyCustodian do
    @moduledoc false
    @behaviour BoundedAuthorityReportAdapter

    @impl true
    def key_snapshot({public, private}),
      do: {:ok, {"wrong-key", public, [:holder_proof, :diagnostic_probe], private}}

    @impl true
    def sign(:diagnostic_probe, message, private),
      do: {:ok, :crypto.sign(:eddsa, :none, message, [private, :ed25519])}

    def sign(_purpose, _message, _reference), do: {:error, :purpose_mismatch}
  end

  defp key(:ed25519), do: TestKeys.holder_keypair()
  defp key(:p256), do: TestKeys.ec_holder_keypair()

  defp store(suite, purposes) do
    {public, private} = key(suite)

    store =
      VersionedCustodian.start(
        %{key_id: "doctor", suite: suite, public: public, private: private},
        purposes
      )

    on_exit(fn -> if Process.alive?(store), do: VersionedCustodian.stop(store) end)
    store
  end

  test "checks required callbacks and fails closed on malformed snapshots" do
    assert %{fatals: [_, _]} = Doctor.check(NoCallbacks, nil, false)
    assert %{fatals: [_]} = Doctor.check(NonexistentCustodian, nil, false)

    for purposes <- [[:unknown], [:grant | :improper], [:grant, :grant]] do
      pid = store(:ed25519, purposes)
      assert %{fatals: [_]} = Doctor.check(VersionedCustodian, pid, true)
      assert VersionedCustodian.calls(pid) == [:snapshot]
    end
  end

  test "static preflight reads one snapshot and applies the requested key suite" do
    for {suite, major, wrong_major} <- [{:ed25519, 1, 3}, {:ed25519, 2, 3}, {:p256, 3, 2}] do
      valid = store(suite, [:holder_proof, :diagnostic_probe])

      assert Doctor.check(VersionedCustodian, valid, false, major) == %{
               fatals: [],
               advisories: []
             }

      assert VersionedCustodian.calls(valid) == [:snapshot]

      wrong = store(suite, [:diagnostic_probe])
      assert %{fatals: [line]} = Doctor.check(VersionedCustodian, wrong, true, wrong_major)
      assert line =~ "wrong key type for --major"
      assert VersionedCustodian.calls(wrong) == [:snapshot]
    end
  end

  test "live preflight signs the fixed probe bytes and demands explicit refusal under a real purpose" do
    for suite <- [:ed25519, :p256] do
      pid = store(suite, [:holder_proof, :diagnostic_probe])
      assert Doctor.check(VersionedCustodian, pid, true) == %{fatals: [], advisories: []}

      assert [:snapshot, {:sign, :diagnostic_probe, 1, message, _signature}, :refused] =
               VersionedCustodian.calls(pid)

      assert message == Custody.diagnostic_probe()
    end

    assert %{fatals: [line]} = Doctor.check(PermissiveCustodian, key(:ed25519), true)
    assert line =~ "did not explicitly refuse"

    {public, _} = key(:ed25519)
    {_, wrong_private} = :crypto.generate_key(:eddsa, :ed25519)
    assert %{fatals: [line]} = Doctor.check(WrongKeyCustodian, {public, wrong_private}, true)
    assert line =~ "failed verification"
  end

  test "live preflight never calls sign when the version lacks the diagnostic purpose" do
    pid = store(:ed25519, [:holder_proof])
    assert %{fatals: [], advisories: [line]} = Doctor.check(VersionedCustodian, pid, true)
    assert line =~ "lacks :diagnostic_probe"
    assert VersionedCustodian.calls(pid) == [:snapshot]
  end

  @tag :capture_shell
  test "run/1 validates usage and reports a clean snapshot" do
    prior = Mix.shell()
    Mix.shell(Mix.Shell.Process)

    try do
      assert catch_exit(Doctor.run([])) == {:shutdown, 1}
      assert_received {:mix_shell, :error, ["[FATAL] --handle <Module> is required"]}

      name = inspect(LiveCliHandle)
      assert catch_exit(Doctor.run(["--handle", name, "--major", "bogus"])) == {:shutdown, 1}
      assert_received {:mix_shell, :error, ["[FATAL] unrecognized or malformed option(s):" <> _]}

      pid = store(:ed25519, [:holder_proof, :diagnostic_probe])

      pid_literal =
        ":erlang.list_to_pid(" <> inspect(:erlang.pid_to_list(pid), charlists: :as_lists) <> ")"

      Doctor.run(["--handle", name, "--ref", pid_literal, "--live"])
      assert_received {:mix_shell, :info, ["[info] key type: Ed25519 (majors 1 and 2)"]}
      assert_received {:mix_shell, :info, ["doctor: clean"]}
    after
      Mix.shell(prior)
    end
  end
end

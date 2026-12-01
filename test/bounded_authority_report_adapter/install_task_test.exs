defmodule BoundedAuthorityReportAdapter.InstallTaskTest do
  use ExUnit.Case, async: false

  alias BoundedAuthorityReportAdapter.TestKeys
  alias BoundedAuthorityReportAdapter.VersionedCustodian
  alias Igniter.Test, as: IT
  alias Mix.Tasks.BoundedAuthorityReportAdapter.Doctor

  defp run_install do
    IT.test_project()
    |> Igniter.compose_task("bounded_authority_report_adapter.install", [
      "--module",
      "MyApp.HolderKey"
    ])
  end

  test "scaffolds a warning-free custody module and a wired version passes the doctor" do
    IT.assert_creates(run_install(), "lib/my_app/holder_key.ex", fn content ->
      assert content =~ "@behaviour BoundedAuthorityReportAdapter"
      assert content =~ ~s(raise "wire MyApp.HolderKey.key_snapshot/1)
      assert content =~ ~s(raise "wire MyApp.HolderKey.sign/3)

      {compiled, diagnostics} = Code.with_diagnostics(fn -> Code.compile_string(content) end)
      assert [{MyApp.HolderKey, _binary}] = compiled
      assert diagnostics == []

      wired =
        content
        |> String.replace("MyApp.HolderKey", "MyApp.WiredHolderKey")
        |> String.replace("_handle", "handle")
        |> String.replace("_purpose, _message, _reference", "purpose, message, reference")
        |> String.replace(
          ~s(raise "wire MyApp.WiredHolderKey.key_snapshot/1 to your custody store"),
          "BoundedAuthorityReportAdapter.VersionedCustodian.key_snapshot(handle)"
        )
        |> String.replace(
          ~s(raise "wire MyApp.WiredHolderKey.sign/3 to your custody store"),
          "BoundedAuthorityReportAdapter.VersionedCustodian.sign(purpose, message, reference)"
        )

      {compiled, diagnostics} = Code.with_diagnostics(fn -> Code.compile_string(wired) end)
      assert [{MyApp.WiredHolderKey, _binary}] = compiled
      assert diagnostics == []

      {public, private} = TestKeys.holder_keypair()
      key = %{key_id: "installer", public: public, private: private, suite: :ed25519}

      store =
        VersionedCustodian.start(key, [
          :holder_proof,
          :diagnostic_probe
        ])

      try do
        assert Doctor.check(
                 MyApp.WiredHolderKey,
                 store,
                 true
               ) ==
                 %{fatals: [], advisories: []}
      after
        VersionedCustodian.stop(store)

        for module <- [MyApp.HolderKey, MyApp.WiredHolderKey] do
          :code.delete(module)
          :code.purge(module)
        end
      end
    end)
  end

  test "imports the dep into the consumer's .formatter.exs" do
    # The formatter file already exists: this is a modification, so assert on
    # the planned diff rather than a creation.
    assert IT.diff(run_install()) =~ "import_deps: [:bounded_authority_report_adapter]"
  end

  test "the no-igniter fallback branch compiles and raises with the remedy" do
    source = File.read!("lib/mix/tasks/bounded_authority_report_adapter.install.ex")

    [_real, fallback] = String.split(source, "else\n", parts: 2)
    # Drop the trailing `end` that closes the outer `if` in the task file.
    {fallback, _closing_end} = String.split_at(fallback, String.length(fallback) - 4)
    fallback = String.trim_trailing(fallback)

    # Compile under a PROBE name: compiling the real name would redefine the
    # loaded task module for the rest of the VM (order-dependent poisoning of
    # the other tests in this module).
    probe = "Mix.Tasks.BoundedAuthorityReportAdapter.InstallFallbackProbe"

    fallback =
      String.replace(
        fallback,
        "defmodule Mix.Tasks.BoundedAuthorityReportAdapter.Install do",
        "defmodule #{probe} do"
      )

    {result, diagnostics} = Code.with_diagnostics(fn -> Code.compile_string(fallback) end)

    assert is_list(result),
           "the no-igniter fallback branch no longer compiles: #{inspect(diagnostics)}"

    for diagnostic <- diagnostics do
      refute diagnostic.severity == :error, inspect(diagnostic)
    end

    assert_raise Mix.Error, ~r/requires the optional :igniter dependency/, fn ->
      String.to_atom("Elixir." <> probe).run([])
    end
  end
end

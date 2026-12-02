if Code.ensure_loaded?(Igniter) do
  defmodule Mix.Tasks.BoundedAuthorityReportAdapter.Install do
    @moduledoc """
    Scaffolds a key-handle module with the two required custody callbacks.

        mix bounded_authority_report_adapter.install --module MyApp.HolderKey

    Both callbacks raise until you wire them to your HSM, KMS or key server. The
    [key custody guide](key-custody.html) describes the snapshot and signing contract.
    """

    use Igniter.Mix.Task

    alias Igniter.Project.Formatter
    alias Igniter.Project.Module

    @shortdoc "Scaffolds a starter key-handle module"

    @impl Igniter.Mix.Task
    def info(_argv, _composing_task) do
      %Igniter.Mix.Task.Info{
        group: :bounded_authority_report_adapter,
        schema: [module: :string],
        required: [:module]
      }
    end

    @impl Igniter.Mix.Task
    def igniter(igniter) do
      module = Module.parse(igniter.args.options[:module])
      path = Module.proper_location(igniter, module)

      igniter
      |> Formatter.import_dep(:bounded_authority_report_adapter)
      |> Igniter.create_new_file(path, starter_handle_source(module))
    end

    defp starter_handle_source(module) do
      """
      defmodule #{inspect(module)} do
        @moduledoc "Key custody for the adapter. See the key custody guide."
        @behaviour BoundedAuthorityReportAdapter

        @impl true
        def key_snapshot(_handle) do
          # Resolve one immutable version. Return its id, public key, allowed
          # purposes and version reference in a single read:
          #   {:ok, {key_id, public_key, purposes, reference}}
          raise "wire #{inspect(module)}.key_snapshot/1 to your custody store"
        end

        @impl true
        def sign(_purpose, _message, _reference) do
          # Resolve the exact version named by reference. Check its allowed
          # purposes and BoundedAuthorityReportAdapter.Custody.purpose(message)
          # before using its key.
          # Return a raw 64-byte signature (Ed25519 or ES256 r || s).
          raise "wire #{inspect(module)}.sign/3 to your custody store"
        end
      end
      """
    end
  end
else
  defmodule Mix.Tasks.BoundedAuthorityReportAdapter.Install do
    @moduledoc """
    Scaffolds a key-handle module when the optional Igniter dependency is installed.

    Add Igniter to your development dependencies using the supported requirement in the
    [compatibility guide](compatibility.html), then rerun.
    """

    use Mix.Task

    @shortdoc "Scaffolds a starter key-handle module"

    @impl Mix.Task
    def run(_arguments) do
      Mix.raise("""
      bounded_authority_report_adapter.install requires the optional :igniter dependency.

      Add it to your dev dependencies and rerun:

          {:igniter, "~> 0.8", only: [:dev, :test]}

      Then: mix bounded_authority_report_adapter.install --module MyApp.HolderKey
      """)
    end
  end
end

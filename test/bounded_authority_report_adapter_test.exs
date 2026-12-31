defmodule BoundedAuthorityReportAdapterTest do
  use ExUnit.Case

  # The scaffold's one load-bearing assertion: the protocol package is reachable
  # from this adapter's dependency closure. The accepted edge-path constraint
  # "the adapter depends only on the public protocol package": rests on this
  # compile-time fact.
  describe "scaffold dependency wiring" do
    test "the public protocol package V1 module is loaded" do
      assert Code.ensure_loaded?(BoundedAuthorityProtocol.V1)
    end

    test "the envelope-verify entry point is callable (the contract this adapter wraps)" do
      # Calling the function is the reliable check: function_exported?/3 on a delegated
      # function depends on load order. An invalid input must return the closed error.
      assert Code.ensure_loaded?(BoundedAuthorityProtocol.V1)
      assert {:error, :invalid} = BoundedAuthorityProtocol.V1.check_envelope(%{}, %{})
    end
  end
end

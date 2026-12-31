defmodule BoundedAuthorityReportAdapter.ReportPreflightTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V3
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.TestKeys

  @not_before 1_000
  @expires_at 2_000

  @profiles [
    {"major 1", Adapter, :sign_report, V1.Operation},
    {"local loopback", Adapter, :sign_local_loopback_report, V1.Operation},
    {"major 2", Adapter.V2, :sign_report, V2.Operation},
    {"major 3", Adapter.V3, :sign_report, V3.Operation}
  ]

  for {name, signer, entry_point, operation_module} <- @profiles do
    @signer signer
    @entry_point entry_point
    @operation_module operation_module

    describe name do
      test "refuses a different holder key before custody signs" do
        {report, _holder, other_holder, signed?} =
          fixture(@signer, @entry_point, @operation_module)

        assert {:error, :holder_key_mismatch} =
                 apply(@signer, @entry_point, [report, other_holder, %{issued_at: @not_before}])

        refute signed?.()
      end

      test "refuses a proof before the grant starts before custody signs" do
        {report, holder, _other_holder, signed?} =
          fixture(@signer, @entry_point, @operation_module)

        assert {:error, :grant_window_mismatch} =
                 apply(@signer, @entry_point, [report, holder, %{issued_at: @not_before - 1}])

        refute signed?.()
      end

      test "refuses a proof at or after grant expiry before custody signs" do
        {report, holder, _other_holder, signed?} =
          fixture(@signer, @entry_point, @operation_module)

        for issued_at <- [@expires_at, @expires_at + 1] do
          assert {:error, :grant_window_mismatch} =
                   apply(@signer, @entry_point, [report, holder, %{issued_at: issued_at}])

          refute signed?.()
        end
      end

      test "refuses an operation the grant does not name before custody signs" do
        {report, holder, _other_holder, signed?} =
          fixture(@signer, @entry_point, @operation_module)

        assert {:error, :operation_mismatch} =
                 apply(@signer, @entry_point, [
                   %{report | operation: "write"},
                   holder,
                   %{issued_at: @not_before}
                 ])

        refute signed?.()
      end

      test "refuses arguments outside the operation's selectors before custody signs" do
        selectors = [{:equals, ["region"], {:string, "us-east"}}]

        {report, holder, _other_holder, signed?} =
          fixture(@signer, @entry_point, @operation_module, selectors)

        for arguments <- [{:object, []}, {:object, [{"region", {:string, "eu-west"}}]}] do
          assert {:error, :selector_mismatch} =
                   apply(@signer, @entry_point, [
                     %{report | cast_arguments: arguments},
                     holder,
                     %{issued_at: @not_before}
                   ])

          refute signed?.()
        end

        within = {:object, [{"region", {:string, "us-east"}}]}

        assert {:ok, %{proof: _}} =
                 apply(@signer, @entry_point, [
                   %{report | cast_arguments: within},
                   holder,
                   %{issued_at: @not_before}
                 ])

        assert signed?.()
      end

      test "signs at the opening of the grant window and just before it closes" do
        {report, holder, _other_holder, signed?} =
          fixture(@signer, @entry_point, @operation_module)

        for issued_at <- [@not_before, @expires_at - 1] do
          assert {:ok, %{proof: _}} =
                   apply(@signer, @entry_point, [report, holder, %{issued_at: issued_at}])
        end

        assert signed?.()
      end
    end
  end

  defp fixture(signer, entry_point, operation_module, selectors \\ [:all]) do
    {issuer, holder, other_holder, signed?} = handles(signer)
    {_holder_module, holder_keypair} = holder
    {:ok, thumbprint} = Adapter.public_key_thumbprint(elem(holder_keypair, 0))

    assert {:ok, %{grant: grant}} =
             signer.sign_grant(
               %{
                 issuer: "https://issuer.example.test",
                 grant_id: "urn:example:grant:read",
                 audiences: ["https://verifier.example.test"],
                 issued_at: @not_before - 10,
                 not_before: @not_before,
                 expires_at: @expires_at,
                 holder_thumbprint: thumbprint,
                 operations: [struct!(operation_module, name: "read", selectors: selectors)]
               },
               issuer
             )

    target =
      case entry_point do
        :sign_local_loopback_report -> "http://127.0.0.1:4000/report"
        :sign_report -> "https://verifier.example.test/report"
      end

    report = %{
      grant_compact: grant,
      operation: "read",
      method: "POST",
      target_uri: target,
      invocation_id: "00000000-0000-4000-8000-000000000001",
      cast_arguments: {:object, []},
      nonce: "challenge"
    }

    {report, holder, other_holder, signed?}
  end

  defp handles(Adapter.V3) do
    {
      {GrantIssuerECKeyHandle, TestKeys.ec_issuer_keypair()},
      {CapturingECKeyHandle, TestKeys.ec_holder_keypair()},
      {CapturingECKeyHandle, TestKeys.ec_keypair(<<3::256>>)},
      fn -> CapturingECKeyHandle.captured_message() != nil end
    }
  end

  defp handles(_ed25519_signer) do
    {
      {GrantIssuerHandle, TestKeys.issuer_keypair()},
      {CountingKeyHandle, TestKeys.holder_keypair()},
      {CountingKeyHandle, :crypto.generate_key(:eddsa, :ed25519, <<3::256>>)},
      fn -> CountingKeyHandle.sign_call_count() > 0 end
    }
  end
end

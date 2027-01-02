defmodule BoundedAuthorityReportAdapter.RoleAttestationGate do
  @moduledoc false

  alias BoundedAuthorityProtocol.RoleAttestation.ES256.V1, as: ES256
  alias BoundedAuthorityProtocol.RoleAttestation.V1, as: Ed25519

  def verify(%{role_attestation: attestation}, snapshot, bounds, :ed25519) do
    verify_issuer(attestation, snapshot, bounds, {
      Ed25519.ExpectedAttestation,
      Ed25519.AttestationFacts,
      &Ed25519.verify_attestation/2
    })
  end

  def verify(%{role_attestation: attestation}, snapshot, bounds, :p256) do
    verify_issuer(attestation, snapshot, bounds, {
      ES256.ExpectedAttestation,
      ES256.AttestationFacts,
      &ES256.verify_attestation/2
    })
  end

  def verify(opts, _snapshot, _bounds, _suite) when not is_map_key(opts, :role_attestation),
    do: :ok

  # The caller supplies the trusted attestor. The same snapshot binds the attestation
  # subject and pins the key version for signing.
  defp verify_issuer(attestation, snapshot, bounds, {expected_module, facts_module, verifier}) do
    expected =
      struct!(expected_module,
        attestor: attestation.attestor,
        subject_key_id: snapshot.key_id,
        subject_public_key: snapshot.public_key,
        now: Map.get_lazy(attestation, :now, fn -> System.system_time(:second) end),
        bounds: bounds
      )

    case verifier.(attestation.compact, expected) do
      {:ok, %{__struct__: ^facts_module, role: "issuer"}} -> :ok
      _refused -> {:error, :invalid_role_attestation}
    end
  end
end

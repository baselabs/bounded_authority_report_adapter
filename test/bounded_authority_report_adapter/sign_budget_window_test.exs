defmodule BoundedAuthorityReportAdapter.SignBudgetWindowTest do
  use ExUnit.Case, async: false

  alias BoundedAuthorityProtocol.BudgetWindow.V1, as: BudgetWindow
  alias BoundedAuthorityProtocol.RoleAttestation.V1, as: RoleAttestation
  alias BoundedAuthorityProtocol.V1.{Bounds, HistoricalPublicKey}
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.TestKeys

  defmodule KeyHandle do
    @moduledoc false
    @behaviour BoundedAuthorityReportAdapter

    @impl true
    def key_snapshot(pid) do
      Agent.get_and_update(pid, fn s ->
        next = %{s | snapshots: s.snapshots + 1, private: s.rotate_to || s.private}
        {{:ok, {s.kid, s.public, s.purposes, {pid, s.public}}}, next}
      end)
    end

    @impl true
    def sign(:budget_window, message, {pid, public}) do
      Agent.get_and_update(pid, fn s ->
        # These fixtures can deliberately return a wrong-key signature to test self-verification.
        ^public = s.public
        signature = :crypto.sign(:eddsa, :none, message, [s.private, :ed25519])
        {{:ok, signature}, %{s | signs: s.signs + 1, message: message}}
      end)
    end
  end

  @now 1_750_000_000

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)

    pid =
      start_supervised!(
        {Agent,
         fn ->
           %{
             purposes: [:budget_window],
             kid: "budget-attestor",
             public: public,
             private: private,
             rotate_to: nil,
             snapshots: 0,
             signs: 0,
             message: nil
           }
         end}
      )

    {holder_public, _holder_private} = TestKeys.holder_keypair()

    {grant, _issuer_public} =
      TestKeys.issuer_signed_grant_compact(TestKeys.holder_thumbprint_raw(holder_public),
        issued_at: @now,
        not_before: @now,
        expires_at: @now + 86_400
      )

    {:ok, grant_digest} = BudgetWindow.grant_digest(grant, %{})

    input = %{
      jti: "urn:example:budget-window:2026-10-24:7",
      iss: "https://issuer.example.test",
      aud: "urn:example:acceptor:kiosk-12",
      budget: "urn:example:budget:fleet-fuel",
      unit: "USD",
      grant_digest: grant_digest,
      allot: 500,
      seq: 7,
      window_start: @now,
      window_end: @now + 86_400,
      iat: @now,
      nbf: @now + 10,
      exp: @now + 3_600
    }

    expected = %BudgetWindow.ExpectedBudgetWindow{
      attestor: %HistoricalPublicKey{
        key_id: "budget-attestor",
        public_key: public,
        valid_from: @now - 3_600,
        valid_before: @now + 86_400
      },
      issuer: input.iss,
      audience: input.aud,
      budget: input.budget,
      unit: input.unit,
      grant_digest: grant_digest,
      min_seq: 0,
      max_age: 300,
      now: @now + 60,
      bounds: Bounds.maximum()
    }

    %{input: input, expected: expected, pid: pid, handle: {KeyHandle, pid}, public: public}
  end

  test "typed signer returns a compact accepted by the protocol package's verifier", c do
    assert {:ok, %{budget_window: compact}} = Adapter.sign_budget_window(c.input, c.handle, %{})

    assert {:ok, facts} = BudgetWindow.verify_attestation(compact, c.expected)
    assert facts.verification == :signature_and_window
    assert facts.trust == :not_evaluated
    assert facts.allot == 500 and facts.seq == 7 and facts.unit == "USD"
    assert {:ok, 125} = BudgetWindow.allotment_headroom(facts, 375)
    assert {:error, :exceeded} = BudgetWindow.allotment_headroom(facts, 501)
    assert Agent.get(c.pid, &{&1.snapshots, &1.signs}) == {1, 1}

    attestation =
      struct!(BudgetWindow.BudgetWindow, Map.put(c.input, :attestor_key_id, "budget-attestor"))

    assert {:ok, signing} = BudgetWindow.attestation_signing_input(attestation, %{})
    assert Agent.get(c.pid, & &1.message) == signing.message
  end

  test "signer owns the key id; input and opts cannot substitute identity or fixed version", c do
    input =
      Map.merge(c.input, %{attestor_key_id: "forged", kid: "forged", public_key: <<0::256>>, v: 9})

    assert {:ok, %{budget_window: compact}} = Adapter.sign_budget_window(input, c.handle)

    for opts <- [%{attestor_key_id: "forged"}, [issued_at: @now]] do
      assert {:error, :invalid_budget_window} = Adapter.sign_budget_window(input, c.handle, opts)
    end

    assert {:ok, decoded} = BudgetWindow.decode_attestation(compact, %{})
    assert decoded.attestor_key_id == "budget-attestor"
    assert decoded.version == 1
    assert {:ok, _} = BudgetWindow.verify_attestation(compact, c.expected)
  end

  test "a key version without :budget_window is refused",
       c do
    Agent.update(c.pid, &%{&1 | purposes: [:holder_proof]})
    assert {:error, :invalid_key_handle} = Adapter.sign_budget_window(c.input, c.handle, %{})

    assert {:error, :invalid_key_handle} = Adapter.sign_budget_window(c.input, :invalid, %{})
    assert Agent.get(c.pid, & &1.signs) == 0
  end

  test "the role-attestation gate applies as it does to grants", c do
    {attestor_public, attestor_private} = :crypto.generate_key(:eddsa, :ed25519)

    mint = fn role ->
      {:ok, input} =
        RoleAttestation.attestation_signing_input(
          %RoleAttestation.RoleAttestation{
            attestor_key_id: "role-attestor",
            jti: "urn:example:attestation:budget-#{role}",
            key_id: "budget-attestor",
            public_key: c.public,
            role: role,
            nbf: @now - 60,
            exp: @now + 3_600
          },
          %{}
        )

      signature = :crypto.sign(:eddsa, :none, input.message, [attestor_private, :ed25519])
      {:ok, compact} = RoleAttestation.assemble_compact(input, signature)
      compact
    end

    attestor = %HistoricalPublicKey{
      key_id: "role-attestor",
      public_key: attestor_public,
      valid_from: @now - 3_600,
      valid_before: @now + 7_200
    }

    option = %{compact: mint.("issuer"), attestor: attestor, now: @now}

    assert {:ok, %{budget_window: compact}} =
             Adapter.sign_budget_window(c.input, c.handle, role_attestation: option)

    assert {:ok, _} = BudgetWindow.verify_attestation(compact, c.expected)

    for bad <- [
          %{option | compact: mint.("holder")},
          %{option | now: @now + 7_200},
          %{option | attestor: %{attestor | public_key: c.public}},
          nil,
          %{compact: "not.a.compact", attestor: attestor}
        ] do
      assert {:error, :invalid_role_attestation} =
               Adapter.sign_budget_window(c.input, c.handle, %{role_attestation: bad})
    end

    assert Agent.get(c.pid, & &1.signs) == 1
  end

  test "a real alternate signing key is rejected by the shared wrong-key guard", c do
    {_public, private} = :crypto.generate_key(:eddsa, :ed25519)
    Agent.update(c.pid, &%{&1 | private: private})
    assert {:error, :signing_failed} = Adapter.sign_budget_window(c.input, c.handle, %{})
  end

  test "a real post-snapshot key rotation is rejected before compact return", c do
    {_public, private} = :crypto.generate_key(:eddsa, :ed25519)
    Agent.update(c.pid, &%{&1 | rotate_to: private})
    assert {:error, :signing_failed} = Adapter.sign_budget_window(c.input, c.handle, %{})
    assert Agent.get(c.pid, &{&1.snapshots, &1.signs}) == {1, 1}
  end

  test "each required member must be present with its scalar shape", c do
    for {key, value} <- c.input do
      assert {:error, :invalid_budget_window} =
               Adapter.sign_budget_window(Map.delete(c.input, key), c.handle, %{})

      invalid = if is_binary(value), do: 123, else: "123"

      assert {:error, :invalid_budget_window} =
               Adapter.sign_budget_window(Map.put(c.input, key, invalid), c.handle, %{})
    end

    assert {:error, :invalid_budget_window} = Adapter.sign_budget_window(:invalid, c.handle, %{})
    assert Agent.get(c.pid, & &1.signs) == 0
  end

  test "the protocol package enforces the structural laws and bounds before signing", c do
    for change <- [
          %{grant_digest: <<1>>},
          %{allot: -1},
          %{seq: 0},
          %{window_start: @now + 11},
          %{window_end: @now + 3_599},
          %{nbf: @now + 3_600},
          %{iat: @now + 11},
          %{exp: @now + 86_401},
          %{unit: ""},
          %{aud: ""}
        ] do
      assert {:error, {:producer_error, :invalid}} =
               Adapter.sign_budget_window(Map.merge(c.input, change), c.handle, %{}),
             "expected the producer to refuse #{inspect(change)}"
    end

    assert {:error, {:producer_error, :invalid}} =
             Adapter.sign_budget_window(c.input, c.handle, %{bounds: %{compact_bytes: 1}})

    assert {:error, {:producer_error, :invalid}} =
             Adapter.sign_budget_window(c.input, c.handle, bounds: %{integer_magnitude: 400})

    assert Agent.get(c.pid, & &1.signs) == 0
  end

  test "malformed options fail closed without signing", c do
    for opts <- [
          :defaults,
          nil,
          %URI{},
          [:bounds],
          [bounds: %{}, bounds: %{}],
          %{"bounds" => %{}}
        ] do
      assert {:error, :invalid_budget_window} =
               Adapter.sign_budget_window(c.input, c.handle, opts)
    end

    assert Agent.get(c.pid, & &1.signs) == 0

    assert {:error, {:producer_error, :invalid}} =
             Adapter.sign_budget_window(c.input, c.handle, bounds: %{compact_bytes: 1})
  end

  test "a changed signature byte, grant, meter or sequence floor is rejected by the verifier",
       c do
    assert {:ok, %{budget_window: compact}} = Adapter.sign_budget_window(c.input, c.handle, %{})

    [h, p, sig] = String.split(compact, ".")
    <<first, rest::binary>> = Base.url_decode64!(sig, padding: false)

    tampered =
      Enum.join(
        [h, p, Base.url_encode64(<<Bitwise.bxor(first, 1), rest::binary>>, padding: false)],
        "."
      )

    assert {:error, :invalid} = BudgetWindow.verify_attestation(tampered, c.expected)

    assert {:error, :invalid} =
             BudgetWindow.verify_attestation(compact, %{
               c.expected
               | grant_digest: :crypto.hash(:sha256, "another grant")
             })

    assert {:error, :invalid} =
             BudgetWindow.verify_attestation(compact, %{c.expected | unit: "EUR"})

    assert {:error, :invalid} =
             BudgetWindow.verify_attestation(compact, %{c.expected | min_seq: 8})

    assert {:error, :invalid} =
             BudgetWindow.verify_attestation(compact, %{c.expected | now: @now})
  end

  test "telemetry emits only closed object and result axes", c do
    id = {__MODULE__, make_ref()}
    events = for phase <- [:start, :stop], do: [:bounded_authority_report_adapter, :sign, phase]
    :ok = :telemetry.attach_many(id, events, &__MODULE__.capture/4, self())
    on_exit(fn -> :telemetry.detach(id) end)

    assert {:error, :invalid_budget_window} = Adapter.sign_budget_window(%{}, c.handle, %{})

    assert_receive {:event, [:bounded_authority_report_adapter, :sign, :start], %{count: 1},
                    %{object: :budget_window} = metadata}

    assert map_size(metadata) == 1

    assert_receive {:event, [:bounded_authority_report_adapter, :sign, :stop],
                    %{duration: duration},
                    %{object: :budget_window, result_class: :invalid_input} = metadata}

    assert map_size(metadata) == 2
    assert is_integer(duration) and duration >= 0
  end

  def capture(event, measurements, metadata, pid),
    do: send(pid, {:event, event, measurements, metadata})
end

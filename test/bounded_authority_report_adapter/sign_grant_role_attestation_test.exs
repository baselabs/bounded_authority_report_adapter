defmodule BoundedAuthorityReportAdapter.SignGrantRoleAttestationTest do
  @moduledoc """
  The role-attestation gate on `sign_grant/3` (`bap-role-attestation/1`). When the caller supplies `:role_attestation`, the gate calls
  `BoundedAuthorityProtocol.RoleAttestation.V1.verify_attestation/2` against the
  caller-trusted attestor, binds the expected subject to the handle's ATOMIC
  `key_snapshot/1` snapshot (never caller input: the lying-handle defeat), and requires
  the attested role to be `"issuer"`. The gate fires BEFORE `sign/3`; a holder-role,
  foreign-subject, wrong-trust-root, or window-expired attestation never signs.

  Every rejection case is effective: without the gate, `sign_grant/3` ignores the option and
  signs, so each `{:error, :invalid_role_attestation}` assertion (and each
  `sign_call_count == 0`) goes RED. The happy path proves no over-rejection; the
  absent-option legs pin the unchanged declaration-only behavior.
  """

  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.RoleAttestation.V1, as: RoleAttestationV1
  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V3, as: ProtocolV3
  alias BoundedAuthorityReportAdapter.TestKeys
  alias BoundedAuthorityReportAdapter.V3
  alias BoundedAuthorityReportAdapter.VersionedCustodian

  @now 1_750_000_000

  @issuer "https://issuer.example.test"
  @audience "https://verifier.example.test"
  @operation "report_external_materialization"

  # A deterministic BA attestor keypair (the trust-root behind the gate).
  @attestor_pair :crypto.generate_key(:eddsa, :ed25519, <<211::256>>)
  @attestor_kid "ba-attestor-1"

  defp holder_thumbprint do
    {holder_pub, _} = TestKeys.holder_keypair()
    TestKeys.holder_thumbprint_raw(holder_pub)
  end

  defp grant_input do
    %{
      issuer: @issuer,
      grant_id: "urn:example:grant:role-test",
      audiences: [@audience],
      issued_at: @now - 100,
      not_before: @now - 100,
      expires_at: @now + 3600,
      holder_thumbprint: holder_thumbprint(),
      operations: [%V1.Operation{name: @operation, selectors: [:all]}]
    }
  end

  defp issuer_handle, do: {GrantIssuerHandle, TestKeys.issuer_keypair()}
  defp counting_issuer_handle, do: {GrantIssuerCountingHandle, TestKeys.issuer_keypair()}

  # Mint a BA-signed attestation compact through BAP's own profile producer (the same
  # surface BA's future issuance direction will call).
  defp mint_attestation(attestor_pair, subject_kid, subject_pub, role, opts \\ []) do
    attestation = %RoleAttestationV1.RoleAttestation{
      attestor_key_id: Keyword.get(opts, :attestor_kid, @attestor_kid),
      jti: Keyword.get(opts, :jti, "urn:example:attestation:role-test"),
      key_id: subject_kid,
      public_key: subject_pub,
      role: role,
      nbf: Keyword.get(opts, :nbf, @now - 100),
      exp: Keyword.get(opts, :exp, @now + 3600)
    }

    {:ok, input} = RoleAttestationV1.attestation_signing_input(attestation, %{})
    {attestor_pub, attestor_priv} = attestor_pair
    sig = :crypto.sign(:eddsa, :none, input.message, [attestor_priv, :ed25519])
    {:ok, compact} = RoleAttestationV1.assemble_compact(input, sig)
    {compact, attestor_pub}
  end

  defp issuer_attestation(role \\ "issuer", opts \\ []) do
    {issuer_pub, _} = TestKeys.issuer_keypair()
    mint_attestation(@attestor_pair, GrantIssuerHandle.issuer_kid(), issuer_pub, role, opts)
  end

  defp trust_root(attestor_pub, opts \\ []) do
    %V1.HistoricalPublicKey{
      key_id: @attestor_kid,
      public_key: attestor_pub,
      valid_from: Keyword.get(opts, :valid_from, @now - 600),
      valid_before: Keyword.get(opts, :valid_before, @now + 7200)
    }
  end

  # ra_overrides merge INTO the :role_attestation map (now / attestor / compact); top-level
  # opts (bounds) are added by the caller around it.
  defp attestation_opts({compact, attestor_pub}, ra_overrides \\ []) do
    base = %{compact: compact, attestor: trust_root(attestor_pub), now: @now}
    %{role_attestation: Map.merge(base, Map.new(ra_overrides))}
  end

  describe "the strengthened gate: a valid BA attestation lets the issuer sign" do
    test "an issuer-attested handle signs a grant that verifies via verify_grant/3" do
      opts = attestation_opts(issuer_attestation())

      assert {:ok, %{grant: compact}} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), issuer_handle(), opts)

      assert {:ok, %V1.GrantFacts{}} =
               V1.verify_grant(compact, trusted_issuer(), expected_grant())
    end

    test "the gate consumes the option map's now (now == nbf accepts, boundary honored)" do
      opts = attestation_opts(issuer_attestation("issuer", nbf: @now, exp: @now + 600))

      assert {:ok, %{grant: _}} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), issuer_handle(), opts)
    end
  end

  describe "a holder-role attestation never signs (the BA-asserted role gate)" do
    test "role == holder -> {:error, :invalid_role_attestation} BEFORE sign/3" do
      handle = counting_issuer_handle()
      opts = attestation_opts(issuer_attestation("holder"))

      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), handle, opts)

      assert GrantIssuerCountingHandle.sign_call_count() == 0
    end

    # The keyword-list options form must not silently drop the gate
    # (a holder-role attestation would sign).
    test "the keyword-list opts idiom runs the gate, not around it" do
      {compact, attestor_pub} = issuer_attestation("holder")
      handle = counting_issuer_handle()

      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(
                 grant_input(),
                 handle,
                 role_attestation: %{
                   compact: compact,
                   attestor: trust_root(attestor_pub),
                   now: @now
                 }
               )

      assert GrantIssuerCountingHandle.sign_call_count() == 0
    end

    test "an explicit nil role_attestation (map form) is malformed, not absent" do
      handle = counting_issuer_handle()

      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), handle, %{
                 role_attestation: nil
               })

      assert GrantIssuerCountingHandle.sign_call_count() == 0
    end

    # The declared purpose is checked first for a holder handle even
    # with a perfectly valid issuer attestation for its own key.
    test "a holder handle with a valid issuer attestation is refused by purpose first" do
      {pub, _} = TestKeys.issuer_keypair()
      attestation_for = mint_attestation(@attestor_pair, "holder-test", pub, "issuer")
      holder_handle = {GrantHolderCountingHandle, TestKeys.holder_keypair()}

      assert {:error, :invalid_key_handle} =
               BoundedAuthorityReportAdapter.sign_grant(
                 grant_input(),
                 holder_handle,
                 attestation_opts(attestation_for)
               )

      assert GrantHolderCountingHandle.sign_call_count() == 0
    end
  end

  describe "the lying handle: the subject binding comes from the snapshot, never the caller" do
    test "an attestation for a DIFFERENT key never signs (key binding)" do
      {foreign_pub, _} = :crypto.generate_key(:eddsa, :ed25519, <<212::256>>)

      {_compact, _} =
        attestation_for =
        mint_attestation(@attestor_pair, "issuer-2026-07", foreign_pub, "issuer")

      handle = counting_issuer_handle()

      # The gate binds to the HANDLE SNAPSHOT: an attestation for another key never signs.
      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(
                 grant_input(),
                 handle,
                 attestation_opts(attestation_for)
               )

      assert GrantIssuerCountingHandle.sign_call_count() == 0
    end

    test "an attestation for a DIFFERENT key id never signs (kid binding)" do
      {issuer_pub, _} = TestKeys.issuer_keypair()
      attestation_for = mint_attestation(@attestor_pair, "some-other-kid", issuer_pub, "issuer")
      handle = counting_issuer_handle()

      # Same discriminator, the kid axis.
      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(
                 grant_input(),
                 handle,
                 attestation_opts(attestation_for)
               )

      assert GrantIssuerCountingHandle.sign_call_count() == 0
    end
  end

  describe "the BA trust-root is caller-trusted and exact" do
    test "a wrong attestor public key never signs" do
      {wrong_pub, _} = :crypto.generate_key(:eddsa, :ed25519, <<213::256>>)
      {compact, _} = issuer_attestation()
      handle = counting_issuer_handle()

      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), handle, %{
                 role_attestation: %{compact: compact, attestor: trust_root(wrong_pub), now: @now}
               })

      assert GrantIssuerCountingHandle.sign_call_count() == 0
    end

    test "an attestation outliving the attestor key's validity never signs" do
      # The attestor window ends BEFORE the attestation's exp: containment fails.
      {compact, attestor_pub} = issuer_attestation("issuer", exp: @now + 8000)
      narrow = trust_root(attestor_pub, valid_before: @now + 4000)
      handle = counting_issuer_handle()

      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), handle, %{
                 role_attestation: %{compact: compact, attestor: narrow, now: @now}
               })

      assert GrantIssuerCountingHandle.sign_call_count() == 0
    end

    test "now == exp never signs (the half-open window)" do
      opts = attestation_opts(issuer_attestation(), now: @now + 3600)
      handle = counting_issuer_handle()

      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), handle, opts)

      assert GrantIssuerCountingHandle.sign_call_count() == 0
    end

    test "tampered attestation bytes never sign" do
      {compact, attestor_pub} = issuer_attestation()
      [header, payload, signature] = String.split(compact, ".")
      i = div(String.length(signature), 2)
      c = String.at(signature, i)
      flipped = if(c == "A", do: "B", else: "A")
      sig_tampered = String.replace(signature, c, flipped, global: false)
      assert sig_tampered != signature
      tampered = header <> "." <> payload <> "." <> sig_tampered
      handle = counting_issuer_handle()

      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), handle, %{
                 role_attestation: %{
                   compact: tampered,
                   attestor: trust_root(attestor_pub),
                   now: @now
                 }
               })

      assert GrantIssuerCountingHandle.sign_call_count() == 0
    end
  end

  describe "malformed option shapes fail closed" do
    test "a non-map role_attestation option" do
      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), issuer_handle(), %{
                 role_attestation: "not-a-map"
               })
    end

    test "missing compact / attestor keys" do
      {compact, _} = issuer_attestation()

      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), issuer_handle(), %{
                 role_attestation: %{
                   attestor: trust_root(elem(issuer_attestation(), 1)),
                   now: @now
                 }
               })

      assert {:error, :invalid_role_attestation} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), issuer_handle(), %{
                 role_attestation: %{compact: compact, now: @now}
               })
    end

    test "an unknown key inside the option is refused before any callback" do
      # The attestation is valid for the handle's own key, so only the extra key refuses it.
      valid = attestation_opts(issuer_attestation())

      assert {:ok, _grant} =
               BoundedAuthorityReportAdapter.sign_grant(
                 grant_input(),
                 counting_issuer_handle(),
                 valid
               )

      assert GrantIssuerCountingHandle.sign_call_count() == 1

      {issuer_pub, _} = TestKeys.issuer_keypair()

      for extra <- [
            # A misspelled :now would otherwise fall back to the wall clock.
            [nwo: @now],
            [{"now", @now}],
            # A caller-supplied subject would look as if it counted.
            [subject_key_id: "issuer-2026-07"],
            [subject_public_key: issuer_pub]
          ] do
        handle = counting_issuer_handle()
        opts = %{role_attestation: Map.merge(valid.role_attestation, Map.new(extra))}

        assert {:error, :invalid_role_attestation} =
                 BoundedAuthorityReportAdapter.sign_grant(grant_input(), handle, opts),
               "#{inspect(extra)} inside :role_attestation must be refused"

        keyword_opts = [role_attestation: Map.to_list(opts.role_attestation)]

        if Enum.all?(Map.keys(opts.role_attestation), &is_atom/1) do
          assert {:error, :invalid_role_attestation} =
                   BoundedAuthorityReportAdapter.sign_grant(grant_input(), handle, keyword_opts)
        end

        # No further sign/3 call after the one valid signing above.
        assert GrantIssuerCountingHandle.sign_call_count() == 1
      end
    end
  end

  describe "absent option: the declared-purpose gate still applies" do
    test "sign_grant without :role_attestation still signs (zero regression)" do
      assert {:ok, %{grant: compact}} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), issuer_handle(), %{})

      assert {:ok, %V1.GrantFacts{}} =
               V1.verify_grant(compact, trusted_issuer(), expected_grant())
    end

    test "bounds still forward (the gate rides the same caller bounds)" do
      %{role_attestation: ra} = attestation_opts(issuer_attestation())
      opts = %{role_attestation: ra, bounds: V1.Bounds.maximum()}

      assert {:ok, %{grant: _}} =
               BoundedAuthorityReportAdapter.sign_grant(grant_input(), issuer_handle(), opts)
    end
  end

  describe "the ordinary V3 grant signer refuses the option" do
    test "V3.sign_grant rejects a map-form role_attestation" do
      {compact, attestor_pub} = issuer_attestation()

      assert {:error, :invalid_role_attestation} =
               V3.sign_grant(grant_input(), issuer_handle(), %{
                 role_attestation: %{
                   compact: compact,
                   attestor: trust_root(attestor_pub),
                   now: @now
                 }
               })
    end

    test "V3.sign_grant rejects the keyword-list idiom too (no silent drop)" do
      assert {:error, :invalid_role_attestation} =
               V3.sign_grant(grant_input(), issuer_handle(), role_attestation: :anything)
    end
  end

  describe "V3.sign_attested_grant/3" do
    setup do
      {public, private} = TestKeys.ec_issuer_keypair()
      {holder, _} = TestKeys.ec_holder_keypair()
      issuer = %{suite: :p256, key_id: "p256-issuer", public: public, private: private}

      input = %{
        grant_input()
        | holder_thumbprint: TestKeys.ec_thumbprint_raw(holder),
          operations: [%ProtocolV3.Operation{name: @operation, selectors: [:all]}]
      }

      store = VersionedCustodian.start(issuer, [:grant])

      on_exit(fn ->
        if Process.alive?(store), do: VersionedCustodian.stop(store)
      end)

      %{input: input, issuer: issuer, store: store, handle: {VersionedCustodian, store}}
    end

    test "signs the same protected header and payload as the ordinary grant signer", c do
      attestation = TestKeys.ec_role_attestation(c.issuer, @now, %{nbf: @now})

      assert {:ok, %{grant: attested}} =
               V3.sign_attested_grant(c.input, c.handle,
                 role_attestation: Map.to_list(attestation)
               )

      assert {:ok, %{grant: ordinary}} = V3.sign_grant(c.input, c.handle)

      assert [:snapshot, {:sign, :grant, 1, first, _}, :snapshot, {:sign, :grant, 1, second, _}] =
               VersionedCustodian.calls(c.store)

      assert first == second
      [header, payload, _] = String.split(attested, ".")
      assert [^header, ^payload, _] = String.split(ordinary, ".")

      trusted = %V1.TrustedIssuer{key_id: c.issuer.key_id, public_key: c.issuer.public}
      assert {:ok, _} = ProtocolV3.verify_grant(attested, trusted, expected_grant())
    end

    test "refuses a missing or malformed option before asking custody for a snapshot", c do
      for opts <- [%{}, [], [role_attestation: nil], [role_attestation: [compact: "bad"]]] do
        assert {:error, :invalid_role_attestation} =
                 V3.sign_attested_grant(c.input, c.handle, opts)

        assert VersionedCustodian.calls(c.store) == []
      end
    end

    test "refuses bad attestations before grant production or signing", c do
      {other_key, _} = TestKeys.ec_holder_keypair()
      valid = TestKeys.ec_role_attestation(c.issuer, @now)

      cases = [
        expired: %{valid | now: @now + 3600},
        wrong_role: TestKeys.ec_role_attestation(c.issuer, @now, %{role: "holder"}),
        wrong_key: TestKeys.ec_role_attestation(c.issuer, @now, %{public_key: other_key}),
        wrong_key_id: TestKeys.ec_role_attestation(c.issuer, @now, %{key_id: "other-issuer"}),
        ed25519: attestation_opts(issuer_attestation()).role_attestation,
        malformed: %{valid | compact: "malformed"}
      ]

      for {{label, attestation}, count} <- Enum.with_index(cases, 1) do
        assert V3.sign_attested_grant(c.input, c.handle, %{role_attestation: attestation}) ==
                 {:error, :invalid_role_attestation},
               inspect(label)

        assert VersionedCustodian.calls(c.store) == List.duplicate(:snapshot, count)
      end

      assert {:error, :invalid_role_attestation} =
               V3.sign_attested_grant(%{}, c.handle, role_attestation: %{valid | compact: "bad"})

      assert {:error, :invalid_grant} =
               V3.sign_attested_grant(%{}, c.handle, role_attestation: valid)

      assert VersionedCustodian.calls(c.store) == List.duplicate(:snapshot, length(cases) + 2)
    end

    test "applies grant bounds to the attestation before signing", c do
      attestation = TestKeys.ec_role_attestation(c.issuer, @now)

      assert {:error, :invalid_role_attestation} =
               V3.sign_attested_grant(c.input, c.handle,
                 role_attestation: attestation,
                 bounds: [anchor_bytes: byte_size(attestation.compact) - 1]
               )

      assert VersionedCustodian.calls(c.store) == [:snapshot]
    end

    test "ordinary V3 grants refuse even a valid ES256 attestation before custody", c do
      attestation = TestKeys.ec_role_attestation(c.issuer, @now)

      assert {:error, :invalid_role_attestation} =
               V3.sign_grant(c.input, c.handle, role_attestation: attestation)

      assert VersionedCustodian.calls(c.store) == []
    end
  end

  defp trusted_issuer do
    {pub, _} = TestKeys.issuer_keypair()
    %V1.TrustedIssuer{key_id: GrantIssuerHandle.issuer_kid(), public_key: pub}
  end

  defp expected_grant do
    %V1.ExpectedGrant{
      issuer: @issuer,
      audience: @audience,
      evaluation_time: @now,
      clock_skew: 60,
      bounds: V1.Bounds.maximum()
    }
  end
end

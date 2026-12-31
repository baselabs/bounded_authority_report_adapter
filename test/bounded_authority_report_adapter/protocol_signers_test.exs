defmodule BoundedAuthorityReportAdapter.ProtocolSignersTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.{BudgetAssertion, Delegation, OfflineGrant, V1, V2}
  alias BoundedAuthorityProtocol.RoleAttestation.V1, as: Role
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.AcpFixtures, as: F
  alias BoundedAuthorityReportAdapter.AcpTestHandle, as: Handle
  alias BoundedAuthorityReportAdapter.GrantSiblingFixtures, as: G

  @signers [:sign_offline_grant, :sign_budget_assertion, :sign_delegated_grant]

  setup do
    c = F.new(&start_supervised!/1)
    child = G.delegated(c, &start_supervised!/1)
    %{c: c, child: child}
  end

  test "offline grant verifies and equals the independent producer and signature",
       %{c: c} = context do
    input = inputs(context).sign_offline_grant
    compact = F.ok!(sign(:sign_offline_grant, input, c.issuer)).grant

    expected = %V1.ExpectedGrant{
      issuer: c.grant_input.issuer,
      audience: hd(c.grant_input.audiences),
      evaluation_time: 150,
      clock_skew: 0,
      bounds: %{}
    }

    check(
      match?(
        {:ok, _},
        OfflineGrant.verify_grant(compact, c.permission_expected.trusted_issuer, expected)
      )
    )

    check(
      V2.verify_grant(compact, c.permission_expected.trusted_issuer, expected) ==
        {:error, :invalid}
    )

    check(
      V1.verify_grant(compact, c.permission_expected.trusted_issuer, expected) ==
        {:error, :invalid}
    )

    signing =
      F.ok!(
        OfflineGrant.grant_signing_input(
          struct!(OfflineGrant.Grant, Map.put(input, :key_id, "issuer")),
          %{}
        )
      )

    exact(c.issuer, compact, signing)
    check(compact == F.ok!(OfflineGrant.assemble_compact(signing, signature(compact), %{})))
  end

  test "budget assertion verifies exact grant and matches producer bytes", %{c: c} = context do
    input = inputs(context).sign_budget_assertion
    compact = F.ok!(sign(:sign_budget_assertion, input, c.issuer)).budget_assertion

    expected = %BudgetAssertion.Expected{
      root_keys: [F.historical("issuer", c.issuer_public)],
      issuer: c.grant_input.issuer,
      audience: hd(c.grant_input.audiences),
      min_seq: 1,
      now: 150,
      bounds: %{}
    }

    facts = F.ok!(BudgetAssertion.verify(compact, c.grant, expected))
    check(facts.trust == :not_evaluated)
    check(BudgetAssertion.headroom(compact, facts, 40) == {:ok, 35})

    signing =
      F.ok!(
        BudgetAssertion.signing_input(
          struct!(BudgetAssertion.Assertion, Map.put(input, :key_id, "issuer")),
          %{}
        )
      )

    exact(c.issuer, compact, signing)
    check(compact == F.ok!(BudgetAssertion.assemble_compact(signing, signature(compact), %{})))
    check(BudgetAssertion.verify(compact, G.offline(c), expected) == {:error, :invalid})
    check(V2.decode_grant(compact, %{}) == {:error, :invalid})
  end

  test "delegated grant verifies through the real chain and signed withdrawal list", %{
    c: c,
    child: child
  } do
    compact = F.ok!(sign(:sign_delegated_grant, child.input, c.holder)).grant
    {chain, expected} = G.chain(c, compact)
    facts = F.ok!(Delegation.check_chain(chain, expected))
    check(facts.depth == 1 and facts.authorization == :not_evaluated)

    signing =
      F.ok!(
        Delegation.grant_signing_input(
          struct!(
            Delegation.Grant,
            Map.put(child.input, :signer_public_key, c.holder_public)
          ),
          %{}
        )
      )

    exact(c.holder, compact, signing)
    check(compact == F.ok!(Delegation.assemble_compact(signing, signature(compact), %{})))
    check(V2.decode_grant(compact, %{}) == {:error, :invalid})
    check(OfflineGrant.decode_grant(compact, %{}) == {:error, :invalid})
    {withdrawn, expected} = G.chain(c, compact, [:crypto.hash(:sha256, compact)])
    check(Delegation.check_chain(withdrawn, expected) == {:error, :invalid})
  end

  for function <- @signers do
    test "#{function}: closed input and options fail before custody", %{c: c} = context do
      function = unquote(function)
      input = Map.fetch!(inputs(context), function)
      pid = holder_for(function, c)
      error = input_error(function)

      bad =
        [nil, [], :input, Map.put(input, :__struct__, __MODULE__)] ++
          Enum.map(Map.keys(input), &Map.delete(input, &1)) ++
          Enum.map(
            [:key_id, :signer_public_key, :extra, "issuer"],
            &Map.put(input, &1, "caller-value")
          ) ++
          Enum.map(input, fn {field, value} ->
            bad_value =
              cond do
                is_binary(value) -> :binary
                is_integer(value) -> "integer"
                is_list(value) -> :list
                is_struct(value) -> Map.from_struct(value)
                true -> 1
              end

            Map.put(input, field, bad_value)
          end)

      for value <- bad do
        Handle.clear_calls(pid)
        check(sign(function, value, pid) == {:error, error})
        check(Handle.calls(pid) == [])
      end

      for opts <- [
            nil,
            :options,
            [bounds: %{}, bounds: %{}],
            [unknown: true],
            [issued_at: 150],
            %{bounds: nil},
            %{bounds: :maximum},
            %{"bounds" => %{}},
            %URI{},
            %{bounds: [depth: 1, depth: 2]}
          ] do
        Handle.clear_calls(pid)
        check(sign(function, input, pid, opts) == {:error, error})
        check(Handle.calls(pid) == [])
      end

      unsupported_attestation(function, input, pid)
    end

    test "#{function}: custody failures key acceptance rotation and strict signatures stay closed",
         %{c: c} = context do
      function = unquote(function)
      input = Map.fetch!(inputs(context), function)

      for mode <- [
            :wrong_key,
            :rotate,
            :short_signature,
            :encoded_signature,
            :list_signature,
            :noncanonical_scalar,
            :nonce_zero,
            :sign_error,
            {:raise, :sign},
            {:throw, :sign},
            {:exit, :sign}
          ] do
        fresh = F.new(&start_supervised!/1)
        fresh_child = G.delegated(fresh, &start_supervised!/1)
        input = Map.fetch!(inputs(%{c: fresh, child: fresh_child}), function)
        pid = holder_for(function, fresh)
        check(match?({:ok, _}, sign(function, input, pid)))
        Handle.mode(pid, mode)
        check(sign(function, input, pid) == {:error, :signing_failed})
      end

      for mode <- invalid_key_modes(function) do
        pid =
          start_supervised!(
            {Handle,
             {[
                :grant,
                :offline_grant,
                :budget_assertion,
                :budget_window,
                :signed_response,
                :content_assertion
              ], "issuer", :ed25519}}
          )

        Handle.mode(pid, mode)
        check(sign(function, input, pid) == {:error, :invalid_key_handle})
        check(:sign not in Handle.calls(pid))
      end

      elliptic = start_supervised!({Handle, {[:grant], "elliptic", :p256}})
      check(sign(function, input, elliptic) == {:error, :invalid_key_handle})
      check(:sign not in Handle.calls(elliptic))

      check(
        sign_handle(function, input, {NoSuchHandle, :ref}, %{}) == {:error, :invalid_key_handle}
      )

      Handle.mode(holder_for(function, c), :honest)
    end

    test "#{function}: producer refusals and assembly bounds precede signing",
         %{c: c} = context do
      function = unquote(function)
      input = Map.fetch!(inputs(context), function)
      pid = holder_for(function, c)

      bad_value = invalid_producer_value(function, input)

      for {value, options} <- [{bad_value, %{}}, {input, %{bounds: %{compact_bytes: 64}}}] do
        Handle.clear_calls(pid)
        check(sign(function, value, pid, options) == {:error, {:producer_error, :invalid}})
        check(:sign not in Handle.calls(pid))
      end

      original = F.ok!(sign(function, input, pid))
      check(sign(function, input, pid, bounds: %{}) == {:ok, original})
      check(sign(function, input, pid, %{bounds: %{}}) == {:ok, original})
    end

    test "#{function}: telemetry is closed and value-free", %{c: c} = context do
      function = unquote(function)
      input = Map.fetch!(inputs(context), function)
      pid = holder_for(function, c)
      object = object(function)
      prefix = [:bounded_authority_report_adapter, :sign]
      id = {__MODULE__, self()}

      :ok =
        :telemetry.attach_many(
          id,
          [prefix ++ [:start], prefix ++ [:stop]],
          &__MODULE__.event/4,
          self()
        )

      on_exit(fn -> :telemetry.detach(id) end)

      for {value, class} <- [{input, :ok}, {%{}, :invalid_input}] do
        _ = sign(function, value, pid)
        assert_receive {:event, %{count: 1}, start}
        check(start == %{object: object})
        assert_receive {:event, measurements, stop}
        check(Map.keys(measurements) == [:duration])
        check(stop == %{object: object, result_class: class})
      end
    end
  end

  test "issuer entries require the issuer snapshot and an attestation for that exact key",
       %{c: c} = context do
    for function <- [:sign_offline_grant, :sign_budget_assertion] do
      input = Map.fetch!(inputs(context), function)
      Handle.clear_calls(c.holder)
      check(sign(function, input, c.holder) == {:error, :invalid_key_handle})
      check(Handle.calls(c.holder) == [:key_snapshot])
      good = attestation(c, c.issuer_public)
      check(match?({:ok, _}, sign(function, input, c.issuer, role_attestation: good)))

      for bad <- [nil, Map.put(good, :compact, "invalid"), attestation(c, c.holder_public)] do
        Handle.clear_calls(c.issuer)

        check(
          sign(function, input, c.issuer, role_attestation: bad) ==
            {:error, :invalid_role_attestation}
        )

        check(:sign not in Handle.calls(c.issuer))
      end
    end
  end

  test "delegation attenuation is checked by the receiver while depth is bounded by the producer",
       %{c: c, child: child} do
    valid = F.ok!(sign(:sign_delegated_grant, child.input, c.holder)).grant
    {chain, expected} = G.chain(c, valid)
    check(match?({:ok, _}, Delegation.check_chain(chain, expected)))

    wider = %{
      child.input
      | operations: [%V2.Operation{name: "outside-parent", selectors: [:all]}]
    }

    compact = F.ok!(sign(:sign_delegated_grant, wider, c.holder)).grant
    {chain, expected} = G.chain(c, compact)
    check(Delegation.check_chain(chain, expected) == {:error, :invalid})
    Handle.clear_calls(c.holder)

    check(
      sign(:sign_delegated_grant, %{child.input | depth: 17}, c.holder) ==
        {:error, {:producer_error, :invalid}}
    )

    check(Handle.calls(c.holder) == [:key_snapshot])
  end

  def event(_, measurements, metadata, owner) do
    if self() == owner, do: send(owner, {:event, measurements, metadata})
  end

  defp unsupported_attestation(:sign_delegated_grant, input, pid) do
    Handle.clear_calls(pid)

    check(
      sign(:sign_delegated_grant, input, pid, role_attestation: %{}) == {:error, :invalid_grant}
    )

    check(Handle.calls(pid) == [])
  end

  defp unsupported_attestation(_, _, _), do: :ok

  defp invalid_key_modes(:sign_delegated_grant),
    do: [
      :short_key,
      :weak_key,
      {:raise, :key_snapshot},
      {:throw, :key_snapshot},
      {:exit, :key_snapshot}
    ]

  defp invalid_key_modes(_),
    do: [
      :short_key,
      :weak_key,
      :empty_id,
      {:raise, :key_snapshot},
      {:throw, :key_snapshot},
      {:exit, :key_snapshot}
    ]

  defp invalid_producer_value(:sign_offline_grant, input),
    do: %{input | limits: %{input.limits | window_end: 201}}

  defp invalid_producer_value(:sign_budget_assertion, input), do: %{input | spent: input.cap + 1}
  defp invalid_producer_value(:sign_delegated_grant, input), do: %{input | depth: 17}

  defp inputs(%{c: c, child: child}) do
    %{
      sign_offline_grant: Map.put(c.grant_input, :limits, G.limits()),
      sign_budget_assertion: %{
        jti: "urn:example:budget:assertion",
        iss: c.grant_input.issuer,
        aud: hd(c.grant_input.audiences),
        grant_digest: :crypto.hash(:sha256, c.grant),
        currency: "USD",
        cap: 100,
        spent: 25,
        seq: 1,
        window_start: 130,
        window_end: 180,
        iat: 140
      },
      sign_delegated_grant: child.input
    }
  end

  defp attestation(c, subject_public) do
    value = %Role.RoleAttestation{
      attestor_key_id: "host",
      jti: "urn:example:issuer-role",
      key_id: "issuer",
      public_key: subject_public,
      role: "issuer",
      nbf: 100,
      exp: 200
    }

    signing = F.ok!(Role.attestation_signing_input(value, %{}))
    signature = F.ok!(Handle.fixture_signature(signing.message, c.host))

    %{
      compact: F.ok!(Role.assemble_compact(signing, signature, %{})),
      attestor: F.historical("host", c.host_public),
      now: 150
    }
  end

  defp exact(pid, compact, signing) do
    check(Handle.message_matches?(pid, signing.message))
    check(Handle.signature_matches?(pid, signing.message, signature(compact)))
  end

  defp signature(compact) do
    [_, _, signature] = String.split(compact, ".")
    Base.url_decode64!(signature, padding: false)
  end

  defp holder_for(:sign_delegated_grant, c), do: c.holder
  defp holder_for(_, c), do: c.issuer
  defp input_error(:sign_budget_assertion), do: :invalid_budget_assertion
  defp input_error(_), do: :invalid_grant
  defp object(:sign_offline_grant), do: :offline_grant
  defp object(:sign_budget_assertion), do: :budget_assertion
  defp object(:sign_delegated_grant), do: :delegated_grant

  defp sign(function, input, pid, opts \\ %{}) do
    Code.ensure_loaded!(Adapter)
    check(function_exported?(Adapter, function, 3))
    sign_handle(function, input, {Handle, pid}, opts)
  rescue
    _ -> flunk("protocol signer did not return a closed result")
  end

  defp sign_handle(:sign_offline_grant, input, handle, opts),
    do: Adapter.sign_offline_grant(input, handle, opts)

  defp sign_handle(:sign_budget_assertion, input, handle, opts),
    do: Adapter.sign_budget_assertion(input, handle, opts)

  defp sign_handle(:sign_delegated_grant, input, handle, opts),
    do: Adapter.sign_delegated_grant(input, handle, opts)

  defp check(true), do: :ok
  defp check(_), do: flunk("protocol signer invariant failed")
end

defmodule BoundedAuthorityReportAdapter.KeywordOptionsHandle do
  @moduledoc false
  # Test-only real-key handle. The term carries the key pair. P-256 signatures are memoized
  # per key and message in the calling process, so two calls that produce the same signing
  # input return byte-identical compacts (ECDSA is randomized; Ed25519 is not).
  @behaviour BoundedAuthorityReportAdapter

  alias BoundedAuthorityReportAdapter.Custody

  @impl true
  def sign(purpose, message, %{role: role} = reference) do
    with true <- purpose in purposes(role),
         {:ok, ^purpose} <- Custody.purpose(message) do
      sign_bytes(message, reference)
    else
      _ -> {:error, :purpose_mismatch}
    end
  end

  defp sign_bytes(message, %{suite: :ed25519, private: private}),
    do: {:ok, :crypto.sign(:eddsa, :none, message, [private, :ed25519])}

  defp sign_bytes(message, %{suite: :p256, private: private}) do
    key = {__MODULE__, :crypto.hash(:sha256, private <> message)}

    signature =
      Process.get(key) ||
        (
          der = :crypto.sign(:ecdsa, :sha256, message, [private, :prime256v1])

          <<0x30, _length, 0x02, r_size, r::binary-size(r_size), 0x02, s_size,
            s::binary-size(s_size)>> = der

          raw =
            <<:binary.decode_unsigned(r)::unsigned-big-256,
              :binary.decode_unsigned(s)::unsigned-big-256>>

          Process.put(key, raw)
          raw
        )

    {:ok, signature}
  end

  @impl true
  def key_snapshot(%{key_id: key_id, public: public, role: role} = reference),
    do: {:ok, {key_id, public, purposes(role), reference}}

  defp purposes(:issuer), do: [:grant, :offline_grant, :budget_window, :budget_assertion]

  defp purposes(:holder),
    do: [
      :holder_proof,
      :loopback_proof,
      :chain_anchor,
      :key_transition,
      :content_assertion,
      :signed_response,
      :artifact_proof,
      :delegated_grant,
      :federation_envelope
    ]
end

defmodule BoundedAuthorityReportAdapter.RefusalProbeHandle do
  @moduledoc false
  # Records any callback the adapter calls, by message to the calling process, and fails it.
  # Used to show that malformed options are refused before any callback runs.
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  def sign(_purpose, _message, _ref), do: called(:sign)

  @impl true
  def key_snapshot(_ref), do: called(:key_snapshot)

  defp called(callback) do
    send(self(), {:callback_called, callback})
    {:error, :probe}
  end
end

defmodule BoundedAuthorityReportAdapter.KeywordOptionsTest do
  @moduledoc """
  Every `sign_*/3` takes its options as a map or as a keyword list, and the two forms are the
  same call: a keyword list is normalized to the equivalent map at the boundary. A list that
  is not a keyword list with unique atom keys is refused with the entry point's closed input
  error, before any key is resolved or anything is signed.
  """

  use ExUnit.Case, async: true

  # The generative tests use :rand, which ExUnit seeds for each test from the run's
  # seed (printed as "Running ExUnit with seed: N"); a failure message repeats it, so
  # `mix test --seed N` reproduces the failing case.

  alias BoundedAuthorityProtocol.BudgetWindow
  alias BoundedAuthorityProtocol.ContentAssertion
  alias BoundedAuthorityProtocol.RoleAttestation
  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V2, as: ProtocolV2
  alias BoundedAuthorityProtocol.V3, as: ProtocolV3
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.KeywordOptionsHandle, as: Handle
  alias BoundedAuthorityReportAdapter.V3

  @now 1_750_000_000
  @iterations 30
  @report_signers [
    "sign_report",
    "sign_local_loopback_report",
    "sign_query_projection",
    "V2.sign_report",
    "V3.sign_report"
  ]

  setup_all do
    key = fn suite, key_id, role, seed ->
      {public, private} =
        case suite do
          :ed25519 -> :crypto.generate_key(:eddsa, :ed25519, :crypto.hash(:sha256, seed))
          :p256 -> :crypto.generate_key(:ecdh, :prime256v1, :crypto.hash(:sha256, seed))
        end

      %{suite: suite, key_id: key_id, role: role, public: public, private: private}
    end

    keys = %{
      issuer: key.(:ed25519, "issuer-key-1", :issuer, "issuer"),
      holder: key.(:ed25519, "holder-key-1", :holder, "holder"),
      next: key.(:ed25519, "next-key-1", :holder, "next"),
      attestor: key.(:ed25519, "attestor-key-1", :holder, "attestor"),
      ec_issuer: key.(:p256, "ec-issuer-key-1", :issuer, "ec-issuer"),
      ec_holder: key.(:p256, "ec-holder-key-1", :holder, "ec-holder"),
      ec_next: key.(:p256, "ec-next-key-1", :holder, "ec-next")
    }

    # Built once: the grant expiry reads the clock, so two calls compared for equality must
    # sign the same input.
    grant_input = grant_input(keys.holder, V1.Operation)
    range_input = grant_input(keys.holder, ProtocolV2.Operation)
    ec_grant_input = grant_input(keys.ec_holder, ProtocolV3.Operation)

    {:ok, %{grant: grant}} = Adapter.sign_grant(grant_input, {Handle, keys.issuer})
    {:ok, %{grant: range_grant}} = Adapter.V2.sign_grant(range_input, {Handle, keys.issuer})
    {:ok, %{grant: ec_grant}} = V3.sign_grant(ec_grant_input, {Handle, keys.ec_issuer})

    %{
      keys: keys,
      grant: grant,
      ec_grant: ec_grant,
      grant_input: grant_input,
      range_grant: range_grant,
      range_input: range_input,
      ec_grant_input: ec_grant_input
    }
  end

  test "a keyword :issued_at sets the proof's issued-at time", %{keys: keys, grant: grant} do
    issued_at = @now - 42

    assert {:ok, %{proof: proof}} =
             Adapter.sign_report(report(grant, "https://api.example/x"), {Handle, keys.holder},
               issued_at: issued_at
             )

    assert {:ok, %{issued_at: ^issued_at}} = V1.decode_proof(proof, %{})
  end

  test "a keyword :role_attestation runs the gate exactly as the map form does",
       %{keys: keys, grant_input: input} do
    attestation = attestation(keys, "holder")

    for opts <- [%{role_attestation: attestation}, [role_attestation: attestation]] do
      assert Adapter.sign_grant(input, {Handle, keys.issuer}, opts) ==
               {:error, :invalid_role_attestation}
    end
  end

  test "a list that is not a keyword list with unique atom keys is the closed input error",
       context do
    malformed = [
      [:bounds],
      [{"bounds", %{}}],
      [{:bounds, %{}}, {:bounds, %{}}],
      [{:bounds, %{}} | :improper_tail],
      [{:bounds, %{}, :extra}]
    ]

    for {name, call, input_error} <- entry_points(context), opts <- malformed do
      assert call.(opts) == {:error, input_error},
             "#{name} with #{inspect(opts)} did not return {:error, #{inspect(input_error)}}"
    end
  end

  test "nil and an atom as options are the closed input error, not the defaults", context do
    for {name, call, input_error} <- entry_points(context), opts <- [nil, :foo] do
      assert call.(opts) == {:error, input_error},
             "#{name} with #{inspect(opts)} did not return {:error, #{inspect(input_error)}}"
    end
  end

  test "omitting the options argument still means the defaults", context do
    for {name, call2} <- two_argument_calls(context) do
      assert {:ok, _signed} = call2.(), "#{name}/2 did not sign with the default options"
    end
  end

  test "any options value that is neither a map nor a keyword list is refused before any callback (property)",
       context do
    probe = {BoundedAuthorityReportAdapter.RefusalProbeHandle, :ref}

    for {name, _call, input_error} <- entry_points(context),
        _iteration <- 1..@iterations do
      opts = random_non_options()
      {^name, call, _input_error} = probe_call(name, context, probe)

      assert call.(opts) == {:error, input_error},
             "#{name} with #{inspect(opts)} did not return {:error, #{inspect(input_error)}} " <>
               "(rerun with --seed #{ExUnit.configuration()[:seed]})"

      refute_received {:callback_called, _callback}
    end
  end

  test "an unknown option key is the closed input error, before any callback", context do
    probe = {BoundedAuthorityReportAdapter.RefusalProbeHandle, :ref}

    cases = [
      {"sign_grant", [role_attestaton: %{}]},
      {"sign_grant", %{"role_attestation" => %{}}},
      {"sign_report", [issue_at: @now]},
      {"V3.sign_report", %{issue_at: @now}},
      {"sign_anchor", [anchord_at: @now]},
      {"sign_content_assertion", [bound: %{}]},
      {"sign_signed_response", [bounds_: %{}]},
      {"sign_budget_window", [role_attestaton: %{}]}
    ]

    for {name, opts} <- cases do
      {^name, call, input_error} = probe_call(name, context, probe)
      assert call.(opts) == {:error, input_error}, "#{name} accepted #{inspect(opts)}"
      refute_received {:callback_called, _callback}
    end

    for {name, call, input_error} <- entry_points(Map.put(context, :probe, probe)),
        opts <- [[{nil, 1}], %{nil => 1}, %{1 => :x}, %URI{}, V1.Bounds.maximum()] do
      assert call.(opts) == {:error, input_error}, "#{name} accepted #{inspect(opts)}"
      refute_received {:callback_called, _callback}
    end
  end

  test "a misspelled role-attestation option does not sign with the gate off", context do
    {"sign_grant", call, :invalid_grant} = probe_call("sign_grant", context, nil)
    assert call.(role_attestaton: attestation(context.keys, "holder")) == {:error, :invalid_grant}
  end

  test "a present but invalid option value is the closed input error, not the default",
       context do
    probe = {BoundedAuthorityReportAdapter.RefusalProbeHandle, :ref}

    cases =
      for name <- @report_signers,
          opts <- [
            [proof_id: nil],
            [proof_id: false],
            [proof_id: 7],
            [issued_at: nil],
            [issued_at: "now"],
            [bounds: nil],
            [bounds: :maximum]
          ],
          do: {name, opts}

    cases =
      cases ++
        for name <- ["sign_anchor", "V2.sign_anchor", "V3.sign_anchor"],
            opts <- [[anchored_at: nil], [anchored_at: 1.5], [bounds: "max"]],
            do: {name, opts}

    for {name, opts} <- cases do
      {^name, call, input_error} = probe_call(name, context, probe)
      assert call.(opts) == {:error, input_error}, "#{name} accepted #{inspect(opts)}"
      refute_received {:callback_called, _callback}
    end
  end

  test "random unknown atom option keys are always refused before any callback (property)",
       context do
    probe = {BoundedAuthorityReportAdapter.RefusalProbeHandle, :ref}

    for {name, call, input_error} <- entry_points(Map.put(context, :probe, probe)),
        _iteration <- 1..@iterations do
      key = String.to_atom("unknown_" <> Integer.to_string(:rand.uniform(1_000_000)))
      known = known_options(name, context)
      opts = Enum.shuffle([{key, Enum.random([nil, 1, "x", %{}, []])} | known])
      form = Enum.random([:map, :keyword])
      opts = if form == :map, do: Map.new(opts), else: opts

      assert call.(opts) == {:error, input_error},
             "#{name} accepted #{inspect(opts)} (rerun with --seed #{ExUnit.configuration()[:seed]})"

      refute_received {:callback_called, _callback}
    end
  end

  test "nested keyword values equal nested maps", %{keys: keys} = context do
    {"sign_report", call, _error} = probe_call("sign_report", context, nil)
    base = [issued_at: @now, proof_id: "urn:example:proof:nested"]

    assert call.(base ++ [bounds: [compact_bytes: 64]]) ==
             call.(base ++ [bounds: %{compact_bytes: 64}])

    {"sign_grant", grant_call, _error} = probe_call("sign_grant", context, nil)
    attestation = attestation(keys, "issuer")

    assert {:ok, _signed} = signed = grant_call.(role_attestation: attestation)
    assert grant_call.(role_attestation: Map.to_list(attestation)) == signed
  end

  test "a malformed nested option is refused before any callback", context do
    probe = {BoundedAuthorityReportAdapter.RefusalProbeHandle, :ref}
    {"sign_grant", grant_call, _error} = probe_call("sign_grant", context, probe)
    attestation = attestation(context.keys, "issuer")

    for value <- [
          nil,
          :attestation,
          [compact: 1],
          [compact: attestation.compact, compact: attestation.compact],
          Map.delete(attestation, :attestor),
          %{attestation | attestor: :not_a_key},
          %{attestation | now: "now"}
        ] do
      assert grant_call.(role_attestation: value) == {:error, :invalid_role_attestation},
             "sign_grant accepted role_attestation: #{inspect(value)}"

      refute_received {:callback_called, _callback}
    end

    for {name, call, input_error} <- entry_points(Map.put(context, :probe, probe)),
        bounds <- [[{:compact_bytes, 1} | :tail], [:compact_bytes], [{"compact_bytes", 1}]] do
      assert call.(bounds: bounds) == {:error, input_error},
             "#{name} accepted bounds: #{inspect(bounds)}"

      refute_received {:callback_called, _callback}
    end
  end

  test "every bounded signer rejects an insufficient compact bound in both option forms",
       context do
    for {name, call, _input_error} <- entry_points(context),
        name != "sign_terminal_receipt",
        options <- [%{bounds: %{compact_bytes: 64}}, [bounds: [compact_bytes: 64]]] do
      assert call.(options) == {:error, {:producer_error, :invalid}}, name
    end
  end

  test "map and keyword options produce byte-identical results (property)", context do
    for {name, call, _input_error} <- entry_points(context) do
      results =
        for iteration <- 1..@iterations do
          options = random_options(name, iteration, context)
          # The keyword form is keyword all the way down: nested maps become keyword lists.
          keyword = options |> Enum.shuffle() |> Enum.map(&keywordize_nested/1)
          result = call.(Map.new(options))

          assert result == call.(keyword),
                 "#{name}: the map and keyword forms of #{inspect(options)} differ " <>
                   "(rerun with --seed #{ExUnit.configuration()[:seed]})"

          result
        end

      # Non-vacuity: the comparison covered signed output, not only errors.
      assert Enum.any?(results, &match?({:ok, _}, &1)), "#{name}: no iteration signed"
    end
  end

  ## entry points and options

  defp entry_points(%{keys: keys} = context) do
    probe = Map.get(context, :probe)
    assertion = assertion()
    holder = probe || {Handle, keys.holder}
    ec_holder = probe || {Handle, keys.ec_holder}
    issuer = probe || {Handle, keys.issuer}
    ec_issuer = probe || {Handle, keys.ec_issuer}

    entry_point_calls(context, assertion, holder, ec_holder, issuer, ec_issuer)
  end

  defp budget_window(grant) do
    {:ok, grant_digest} = BudgetWindow.V1.grant_digest(grant, %{})

    %{
      jti: "urn:example:budget-window:1",
      iss: "https://issuer.example",
      aud: "urn:example:acceptor",
      budget: "urn:example:budget",
      unit: "USD",
      grant_digest: grant_digest,
      allot: 100,
      seq: 1,
      window_start: @now,
      window_end: @now + 86_400,
      iat: @now,
      nbf: @now,
      exp: @now + 3600
    }
  end

  defp response do
    %{
      iss: "urn:example:responder",
      aud: "urn:example:requester",
      iat: @now,
      status: 200,
      request_digest: :crypto.hash(:sha256, "request"),
      content: "response body",
      context_digest: :crypto.hash(:sha256, "context"),
      provenance: ["responder/1"]
    }
  end

  defp assertion do
    {:ok, content_digest} = ContentAssertion.V1.content_digest("survey data", %{})

    %{
      jti: "urn:example:assertion:1",
      iss: "urn:example:issuer",
      aud: "urn:example:audience",
      sub: "urn:example:subject",
      profile: "urn:example:profile/1",
      profile_digest: :crypto.hash(:sha256, "profile"),
      content_digest: content_digest,
      gen: 1,
      prev: <<0::256>>,
      iat: @now,
      nbf: @now,
      exp: @now + 3600
    }
  end

  defp entry_point_calls(context, assertion, holder, ec_holder, issuer, ec_issuer) do
    %{keys: keys, grant: grant, ec_grant: ec_grant} = context
    %{range_grant: range_grant, range_input: range_input} = context

    offline =
      Map.put(range_input, :limits, %BoundedAuthorityProtocol.OfflineGrant.Limits{
        count: 10,
        currency: "USD",
        value: 100,
        window_end: @now + 1800,
        freshness: 60
      })

    budget_assertion = %{
      jti: "urn:example:budget:options",
      iss: range_input.issuer,
      aud: hd(range_input.audiences),
      grant_digest: :crypto.hash(:sha256, range_grant),
      currency: "USD",
      cap: 100,
      spent: 25,
      seq: 1,
      window_start: @now,
      window_end: @now + 1800,
      iat: @now
    }

    delegated =
      Map.merge(range_input, %{
        parent_compact: range_grant,
        grant_id: "urn:example:child:options",
        depth: 1,
        offline: nil
      })

    query = %{
      grant_compact: range_grant,
      invocation_id: report(grant, "https://api.example/x").invocation_id,
      operation: "run_job",
      query: BoundedAuthorityReportAdapter.AcpFixtures.query()
    }

    [
      {"sign_offline_grant", &Adapter.sign_offline_grant(offline, issuer, &1), :invalid_grant},
      {"sign_budget_assertion", &Adapter.sign_budget_assertion(budget_assertion, issuer, &1),
       :invalid_budget_assertion},
      {"sign_delegated_grant", &Adapter.sign_delegated_grant(delegated, holder, &1),
       :invalid_grant},
      {"sign_terminal_receipt",
       &Adapter.sign_terminal_receipt(
         %{
           content_digest:
             "sha-256:" <> Base.url_encode64(:crypto.hash(:sha256, "terminal"), padding: false)
         },
         holder,
         &1
       ), :invalid_terminal_receipt},
      {"sign_query_projection", &Adapter.sign_query_projection(query, holder, &1),
       :invalid_report},
      {"sign_signed_response", &Adapter.sign_signed_response(response(), holder, &1),
       :invalid_signed_response},
      {"sign_budget_window", &Adapter.sign_budget_window(budget_window(grant), issuer, &1),
       :invalid_budget_window},
      {"V2.sign_report",
       &Adapter.V2.sign_report(report(range_grant, "https://api.example/x"), holder, &1),
       :invalid_report},
      {"V2.sign_grant", &Adapter.V2.sign_grant(range_input, issuer, &1), :invalid_grant},
      {"V2.sign_anchor", &Adapter.V2.sign_anchor(anchor_input(), holder, &1), :invalid_anchor},
      {"V2.sign_key_transition",
       &Adapter.V2.sign_key_transition(transition_input(keys.next), holder, &1),
       :invalid_transition},
      {"sign_report", &Adapter.sign_report(report(grant, "https://api.example/x"), holder, &1),
       :invalid_report},
      {"sign_local_loopback_report",
       &Adapter.sign_local_loopback_report(report(grant, "http://127.0.0.1:4000/x"), holder, &1),
       :invalid_report},
      {"sign_grant", &Adapter.sign_grant(context.grant_input, issuer, &1), :invalid_grant},
      {"sign_anchor", &Adapter.sign_anchor(anchor_input(), holder, &1), :invalid_anchor},
      {"sign_key_transition",
       &Adapter.sign_key_transition(transition_input(keys.next), holder, &1),
       :invalid_transition},
      {"sign_content_assertion", &Adapter.sign_content_assertion(assertion, holder, &1),
       :invalid_content_assertion},
      {"V3.sign_report",
       &V3.sign_report(report(ec_grant, "https://api.example/x"), ec_holder, &1),
       :invalid_report},
      {"V3.sign_grant", &V3.sign_grant(context.ec_grant_input, ec_issuer, &1), :invalid_grant},
      {"V3.sign_anchor", &V3.sign_anchor(anchor_input(), ec_holder, &1), :invalid_anchor},
      {"V3.sign_key_transition",
       &V3.sign_key_transition(transition_input(keys.ec_next), ec_holder, &1),
       :invalid_transition}
    ]
  end

  defp keywordize_nested({:bounds, bounds}) when is_map(bounds) and not is_struct(bounds),
    do: {:bounds, Map.to_list(bounds)}

  defp keywordize_nested({:role_attestation, attestation}) when is_map(attestation),
    do: {:role_attestation, Map.to_list(attestation)}

  defp keywordize_nested(option), do: option

  # Valid options for an entry point, a random subset (possibly empty).
  defp known_options(name, context) do
    name |> random_options(0, context) |> Enum.filter(fn _option -> :rand.uniform(2) == 1 end)
  end

  # A random value that is neither a map nor a proper keyword list with unique atom keys.
  defp random_non_options do
    generators = [
      fn -> nil end,
      fn -> Enum.random([true, false, :foo, :defaults, :bounds]) end,
      fn -> :rand.uniform(1_000_000) - 500_000 end,
      fn -> :rand.uniform() * 1000 end,
      fn -> {:bounds, %{}} end,
      fn -> :crypto.strong_rand_bytes(:rand.uniform(16)) end,
      fn -> ~c"bounds" end,
      fn -> [{:bounds, %{}} | :tail] end,
      fn -> [bounds: %{}, bounds: %{}] end,
      fn -> [{"bounds", %{}}] end,
      fn -> make_ref() end,
      fn -> fn -> %{} end end
    ]

    Enum.random(generators).()
  end

  # The same entry point called with a handle that records callbacks; the input is valid,
  # so only the options can make it refuse.
  defp probe_call(name, context, probe) do
    context |> Map.put(:probe, probe) |> entry_points() |> List.keyfind(name, 0)
  end

  defp two_argument_calls(%{keys: keys, grant: grant, ec_grant: ec_grant} = context) do
    holder = {Handle, keys.holder}
    ec_holder = {Handle, keys.ec_holder}

    [
      {"sign_anchor", fn -> Adapter.sign_anchor(anchor_input(), holder) end},
      {"sign_key_transition",
       fn -> Adapter.sign_key_transition(transition_input(keys.next), holder) end},
      {"sign_grant", fn -> Adapter.sign_grant(context.grant_input, {Handle, keys.issuer}) end},
      {"sign_report",
       fn -> Adapter.sign_report(report(grant, "https://api.example/x"), holder) end},
      {"sign_local_loopback_report",
       fn ->
         Adapter.sign_local_loopback_report(report(grant, "http://127.0.0.1:4000/x"), holder)
       end},
      {"V3.sign_report",
       fn -> V3.sign_report(report(ec_grant, "https://api.example/x"), ec_holder) end},
      {"V3.sign_grant",
       fn -> V3.sign_grant(context.ec_grant_input, {Handle, keys.ec_issuer}) end},
      {"V3.sign_anchor", fn -> V3.sign_anchor(anchor_input(), ec_holder) end},
      {"V3.sign_key_transition",
       fn -> V3.sign_key_transition(transition_input(keys.ec_next), ec_holder) end},
      {"sign_content_assertion", fn -> Adapter.sign_content_assertion(assertion(), holder) end}
    ]
  end

  # A random option set for one entry point. Options that default to a fresh value (the
  # proof's id and time, the anchor's time) are always given, so that two calls can agree;
  # every other option is present or absent at random, with random values.
  defp random_options(name, iteration, %{keys: keys}) do
    bounds = Enum.random([%{}, V1.Bounds.maximum(), %{compact_bytes: 64}])
    maybe = fn option -> if :rand.uniform(2) == 1, do: [option], else: [] end

    case name do
      "sign_terminal_receipt" ->
        [issued_at: @now - :rand.uniform(200)]

      report when report in @report_signers ->
        [
          issued_at: @now - :rand.uniform(200),
          proof_id: "urn:example:proof:#{iteration}-#{:rand.uniform(1_000_000)}"
        ] ++ maybe.({:bounds, bounds})

      anchor when anchor in ["sign_anchor", "V2.sign_anchor", "V3.sign_anchor"] ->
        [anchored_at: @now - :rand.uniform(200)] ++ maybe.({:bounds, bounds})

      issuer
      when issuer in [
             "sign_grant",
             "sign_offline_grant",
             "sign_budget_assertion",
             "sign_budget_window",
             "V2.sign_grant"
           ] ->
        role = Enum.random(["issuer", "holder"])
        maybe.({:bounds, bounds}) ++ maybe.({:role_attestation, attestation(keys, role)})

      "V3.sign_grant" ->
        maybe.({:bounds, bounds}) ++ maybe.({:role_attestation, :anything})

      _bounds_only ->
        maybe.({:bounds, bounds})
    end
  end

  ## fixtures

  defp grant_input(holder, operation_module) do
    {:ok, holder_thumbprint} = Adapter.public_key_thumbprint(holder.public)

    %{
      issuer: "https://issuer.example",
      grant_id: "urn:example:grant:1",
      audiences: ["https://api.example"],
      issued_at: @now - 600,
      not_before: @now - 600,
      expires_at: System.system_time(:second) + 3600,
      holder_thumbprint: holder_thumbprint,
      operations: [struct(operation_module, name: "run_job", selectors: [:all])]
    }
  end

  defp report(grant, target_uri) do
    %{
      grant_compact: grant,
      operation: "run_job",
      method: "POST",
      target_uri: target_uri,
      invocation_id: "2b3c4d5e-6f70-4a8b-9c0d-1e2f3a4b5c6d",
      cast_arguments: {:object, [{"job", {:string, "nightly-backup"}}]},
      nonce: "nonce-1"
    }
  end

  defp anchor_input do
    %{
      anchor_id: "urn:example:anchor:1",
      chain_id: "urn:example:chain:jobs",
      sequence: 1,
      chain_hash: :crypto.hash(:sha256, "job log entry 1")
    }
  end

  defp transition_input(next) do
    %{
      transition_id: "urn:example:transition:1",
      chain_id: "urn:example:chain:jobs",
      effective_at: @now,
      next_key_id: next.key_id,
      next_public_key: next.public
    }
  end

  # A role attestation for the issuer key, signed by the attestor with the protocol
  # package's documented producer and assembler.
  defp attestation(keys, role) do
    {:ok, input} =
      RoleAttestation.V1.attestation_signing_input(
        %RoleAttestation.V1.RoleAttestation{
          attestor_key_id: keys.attestor.key_id,
          jti: "urn:example:attestation:#{role}",
          key_id: keys.issuer.key_id,
          public_key: keys.issuer.public,
          role: role,
          nbf: @now - 600,
          exp: @now + 3600
        },
        %{}
      )

    signature = :crypto.sign(:eddsa, :none, input.message, [keys.attestor.private, :ed25519])
    {:ok, compact} = RoleAttestation.V1.assemble_compact(input, signature)

    %{
      compact: compact,
      attestor: %V1.HistoricalPublicKey{
        key_id: keys.attestor.key_id,
        public_key: keys.attestor.public,
        valid_from: @now - 3600,
        valid_before: @now + 3600
      },
      now: @now
    }
  end
end

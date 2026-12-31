defmodule BoundedAuthorityReportAdapter.AcpSignersTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, as: PA
  alias BoundedAuthorityProtocol.Ed25519
  alias BoundedAuthorityProtocol.SessionBounds, as: SB
  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.AcpFixtures, as: F
  alias BoundedAuthorityReportAdapter.AcpTestHandle, as: Handle

  @signers [:sign_permission_answer, :sign_session_proof, :sign_enforcement_acknowledgment]

  setup do
    %{c: F.new(&start_supervised!/1)}
  end

  for name <- @signers do
    @tag acp_signer: name
    test "#{name} signs exact producer bytes and verifies with non-authorizing facts", %{
      c: c,
      acp_signer: name
    } do
      {report, pid, opts} = input(c, name)
      output = sign(name, report, pid, opts) |> F.ok!()
      facts = verify(name, output, c) |> F.ok!()
      check(Map.get(facts, :authorization, Map.get(facts, :trust)) == :not_evaluated)
      signing = producer(name, c, %{}) |> F.ok!()
      check(Handle.message_matches?(pid, signing.message))
      compact = compact(output)
      [header, payload, encoded] = String.split(compact, ".")
      signature = Base.url_decode64!(encoded, padding: false)
      check(header <> "." <> payload == signing.message)
      check(Handle.signature_matches?(pid, signing.message, signature))

      check(Handle.calls(pid) == [:key_snapshot, :sign])
      check(sign(name, report, pid, Map.to_list(opts)) == {:ok, output})
      check(sign(name, report, pid, Map.put(opts, :bounds, V1.Bounds.maximum())) == {:ok, output})
      check(sign(name, report, pid, Map.put(opts, :bounds, [])) == {:ok, output})

      if name == :sign_permission_answer do
        check(
          output.grant == report.grant_compact and
            output.selected_option == report.selected_option
        )
      end
    end

    @tag acp_signer: name
    test "#{name} rejects every missing member and closed-report violation before custody", %{
      c: c,
      acp_signer: name
    } do
      {report, pid, opts} = input(c, name)
      required = Map.keys(report) -- if(name == :sign_permission_answer, do: [:nonce], else: [])

      malformed = [
        nil,
        [],
        "report",
        Map.put(report, :__struct__, __MODULE__),
        Map.put(report, :unknown, true),
        Map.new(report, fn {k, v} -> {Atom.to_string(k), v} end)
      ]

      malformed =
        malformed ++
          Enum.map(required, &Map.delete(report, &1)) ++
          Enum.map(required, &Map.put(report, &1, nil))

      for bad <- malformed do
        Handle.clear_calls(pid)
        check(sign(name, bad, pid, opts) == {:error, :invalid_report})
        check(Handle.calls(pid) == [])
      end
    end

    @tag acp_signer: name
    test "#{name} refuses malformed options and nested option shapes before custody", %{
      c: c,
      acp_signer: name
    } do
      {report, pid, _opts} = input(c, name)

      for bad <- [
            nil,
            false,
            1,
            "options",
            {:bounds, %{}},
            %{__struct__: __MODULE__},
            [issued_at: 150, issued_at: 151],
            [{"issued_at", 150}],
            [:bad],
            [{:issued_at, 150} | :tail],
            %{issued_at: nil},
            %{issued_at: false},
            %{bounds: nil},
            %{bounds: false},
            %{bounds: [depth: 4, depth: 5]},
            %{bounds: [{:depth, 4} | :tail]},
            %{bounds: ["bad"]},
            %{bounds: %{__struct__: __MODULE__}},
            %{grant_major: 2},
            %{suite: :ed25519},
            %{unknown: true}
          ] do
        Handle.clear_calls(pid)
        check(sign(name, report, pid, bad) == {:error, :invalid_report})
        check(Handle.calls(pid) == [])
      end

      if name != :sign_session_proof do
        check(
          sign(name, report, pid, %{proof_id: "urn:example:override"}) ==
            {:error, :invalid_report}
        )
      else
        for value <- [nil, false, 1],
            do: check(sign(name, report, pid, %{proof_id: value}) == {:error, :invalid_report})
      end
    end

    @tag acp_signer: name
    test "#{name} propagates resource limits through producer and assembly", %{
      c: c,
      acp_signer: name
    } do
      {report, pid, opts} = input(c, name)

      report =
        if Map.has_key?(report, :grant_compact) do
          operation =
            if name == :sign_permission_answer,
              do: "ba.acp.permission.approve",
              else: "ba.acp.session.create"

          grant_input = %{
            c.grant_input
            | operations: Enum.filter(c.grant_input.operations, &(&1.name == operation))
          }

          grant = F.ok!(Adapter.V2.sign_grant(grant_input, {Handle, c.issuer})).grant
          %{report | grant_compact: grant}
        else
          report
        end

      valid = sign(name, report, pid, opts) |> F.ok!() |> compact()

      for bounds <- [
            %{compact_bytes: byte_size(valid) - 1},
            %{depth: 0},
            %{unknown: 1},
            %{digest_bytes: 31},
            %{string_bytes: 1}
          ] do
        Handle.clear_calls(pid)

        check(
          sign(name, report, pid, Map.put(opts, :bounds, bounds)) ==
            {:error, {:producer_error, :invalid}}
        )
      end

      check(
        sign(name, report, pid, Map.put(opts, :bounds, %{compact_bytes: byte_size(valid)}))
        |> elem(0) == :ok
      )
    end

    @tag acp_signer: name
    test "#{name} rejects wrong keys rotation malformed signatures and callback faults", %{
      c: c,
      acp_signer: name
    } do
      {report, original_pid, opts} = input(c, name)

      for mode <- [
            :wrong_key,
            :rotate,
            :short_signature,
            :encoded_signature,
            :list_signature,
            :sign_error,
            :noncanonical_scalar,
            :nonce_zero,
            {:raise, :sign},
            {:throw, :sign},
            {:exit, :sign}
          ] do
        purposes = [:holder_proof, :permission_answer_proof, :enforcement_acknowledgment]
        pid = start_supervised!({Handle, {purposes, "host", :ed25519}})
        sign(name, report, pid, opts) |> F.ok!()
        Handle.mode(pid, mode)
        check(sign(name, report, pid, opts) == {:error, :signing_failed})
      end

      for mode <- [
            :short_key,
            :weak_key,
            {:raise, :key_snapshot},
            {:throw, :key_snapshot},
            {:exit, :key_snapshot}
          ] do
        Handle.mode(original_pid, mode)
        Handle.clear_calls(original_pid)
        check(sign(name, report, original_pid, opts) == {:error, :invalid_key_handle})
        check(:sign not in Handle.calls(original_pid))
      end

      Handle.mode(original_pid, :honest)
      ec = start_supervised!({Handle, {[:enforcement_acknowledgment], "host", :p256}})
      check(sign(name, report, ec, opts) == {:error, :invalid_key_handle})
      check(:sign not in Handle.calls(ec))

      for handle <- [nil, {NoSuchAcpHandle, :missing}, {Handle, :not_a_pid}] do
        check(call(name, [report, handle, opts]) == {:error, :invalid_key_handle})
      end
    end

    @tag acp_signer: name
    test "#{name} emits only closed value-free telemetry for success and failure", %{
      c: c,
      acp_signer: name
    } do
      {report, pid, opts} = input(c, name)
      id = {__MODULE__, name, make_ref()}
      prefix = [:bounded_authority_report_adapter, :sign]

      :ok =
        :telemetry.attach_many(
          id,
          [prefix ++ [:start], prefix ++ [:stop]],
          &__MODULE__.receive_event/4,
          self()
        )

      on_exit(fn -> :telemetry.detach(id) end)

      object =
        case name do
          :sign_permission_answer -> :permission_answer
          :sign_session_proof -> :session_proof
          :sign_enforcement_acknowledgment -> :enforcement_acknowledgment
        end

      for {options, result_class} <- [{opts, :ok}, {nil, :invalid_input}] do
        sign(name, report, pid, options)

        assert_receive {:acp_event, [:bounded_authority_report_adapter, :sign, :start],
                        %{count: 1}, %{object: ^object}}

        assert_receive {:acp_event, [:bounded_authority_report_adapter, :sign, :stop],
                        %{duration: duration}, metadata}

        check(is_integer(duration) and duration >= 0)
        check(metadata == %{object: object, result_class: result_class})
      end
    end
  end

  def receive_event(event, measurements, metadata, pid) do
    if self() == pid, do: send(pid, {:acp_event, event, measurements, metadata})
  end

  test "permission request closure and malformed typed trees fail before every callback", %{c: c} do
    for request <- [
          nil,
          [],
          "request",
          Map.delete(c.permission.request, :operation),
          Map.delete(c.permission.request, :session_id),
          Map.delete(c.permission.request, :cast_arguments),
          Map.put(c.permission.request, :unknown, true),
          Map.put(c.permission.request, :__struct__, PA.Request),
          Map.new(c.permission.request, fn {k, v} -> {Atom.to_string(k), v} end),
          %{c.permission.request | operation: nil},
          %{c.permission.request | session_id: nil}
        ] do
      Handle.clear_calls(c.holder)

      check(
        sign(:sign_permission_answer, %{c.permission | request: request}, c.holder, %{
          issued_at: 150
        }) == {:error, :invalid_report}
      )

      check(Handle.calls(c.holder) == [])
    end

    for arguments <- [
          nil,
          %{},
          {:object, [{"duplicate", nil}, {"duplicate", nil}]},
          {:object, [{"bad", {:integer, "1"}}]},
          {:array, [nil | :tail]},
          {:string, <<255>>}
        ] do
      Handle.clear_calls(c.holder)
      request = %{c.permission.request | cast_arguments: arguments}

      result =
        sign(:sign_permission_answer, %{c.permission | request: request}, c.holder, %{
          issued_at: 150
        })

      check(result in [{:error, :invalid_report}, {:error, {:producer_error, :invalid}}])
      check(Handle.calls(c.holder) == [])
    end
  end

  test "session and acknowledgment digest failures precede signing for every digest field", %{
    c: c
  } do
    for name <- [:sign_session_proof, :sign_enforcement_acknowledgment],
        field <- [:bounds_digest, :statement_digest] do
      {report, pid, opts} = input(c, name)

      for digest <- [
            <<>>,
            :binary.copy(<<1>>, 31),
            :binary.copy(<<1>>, 33),
            <<0::256>>,
            String.duplicate("ab", 32)
          ] do
        Handle.clear_calls(pid)

        check(
          sign(name, Map.put(report, field, digest), pid, opts) ==
            {:error, {:producer_error, :invalid}}
        )

        check(:sign not in Handle.calls(pid))
      end

      for digest <- [nil, false, 0, [], {:bytes, <<1>>}] do
        Handle.clear_calls(pid)
        check(sign(name, Map.put(report, field, digest), pid, opts) == {:error, :invalid_report})
        check(Handle.calls(pid) == [])
      end
    end
  end

  test "proper-list and required challenge shapes are checked before custody", %{c: c} do
    for {name, field} <- [
          {:sign_session_proof, :roots},
          {:sign_session_proof, :tool_servers},
          {:sign_enforcement_acknowledgment, :mechanisms}
        ] do
      {report, pid, opts} = input(c, name)

      for bad <- [nil, %{}, [1 | :tail]] do
        Handle.clear_calls(pid)
        check(sign(name, Map.put(report, field, bad), pid, opts) == {:error, :invalid_report})
        check(Handle.calls(pid) == [])
      end
    end

    for nonce <- [nil, "", false, []] do
      Handle.clear_calls(c.holder)

      check(
        sign(:sign_session_proof, %{c.session | nonce: nonce}, c.holder, %{issued_at: 150}) ==
          {:error, :invalid_report}
      )

      check(Handle.calls(c.holder) == [])
    end
  end

  test "protocol grammar refusals reach no signing callback", %{c: c} do
    for {name, report} <- [
          {:sign_permission_answer, %{c.permission | selected_option: ""}},
          {:sign_permission_answer, %{c.permission | proof_id: ""}},
          {:sign_session_proof,
           %{c.session | roots: [%{"path" => "relative", "mode" => "read"}]}},
          {:sign_session_proof, %{c.session | tool_servers: [%{"type" => "unknown"}]}},
          {:sign_enforcement_acknowledgment,
           %{
             c.acknowledgment
             | mechanisms: [%{"member" => "/publication", "mechanism" => "best-effort"}]
           }},
          {:sign_enforcement_acknowledgment,
           %{
             c.acknowledgment
             | mechanisms: [%{"member" => "/unknown", "mechanism" => "deny-all"}]
           }},
          {:sign_enforcement_acknowledgment,
           %{c.acknowledgment | mechanisms: [%{member: "/publication", mechanism: "deny-all"}]}}
        ] do
      {_original, pid, opts} = input(c, name)
      Handle.clear_calls(pid)
      check(sign(name, report, pid, opts) == {:error, {:producer_error, :invalid}})
      check(:sign not in Handle.calls(pid))
    end

    Handle.clear_calls(c.holder)

    check(
      sign(:sign_permission_answer, %{c.permission | nonce: false}, c.holder, %{issued_at: 150}) ==
        {:error, :invalid_report}
    )

    check(Handle.calls(c.holder) == [])
  end

  test "both holder signers refuse real grants of majors one and three before custody", %{c: c} do
    grants = F.alternate_grants(c, &start_supervised!/1)

    for name <- [:sign_permission_answer, :sign_session_proof],
        grant <- [grants.standard, grants.elliptic, "invalid"] do
      {report, pid, opts} = input(c, name)
      Handle.clear_calls(pid)
      check(sign(name, %{report | grant_compact: grant}, pid, opts) == {:error, :invalid_report})
      check(Handle.calls(pid) == [])
    end
  end

  test "strict nonce-zero refusal has a real backend-positive signature control", %{c: c} do
    signing = F.ok!(PA.proof_signing_input(F.permission_proof(c), %{}))
    Handle.mode(c.holder, :nonce_zero)
    signature = F.ok!(Handle.fixture_signature(signing.message, c.holder))
    check(:crypto.verify(:eddsa, :none, signing.message, signature, [c.holder_public, :ed25519]))
    check(not Ed25519.verify_strict(signing.message, signature, c.holder_public))

    check(
      sign(:sign_permission_answer, c.permission, c.holder, %{issued_at: 150}) ==
        {:error, :signing_failed}
    )
  end

  test "permission permits absent or nil nonce and uses the report proof identifier", %{c: c} do
    expected = %{c.permission_expected | nonce: :not_required}

    for report <- [Map.delete(c.permission, :nonce), %{c.permission | nonce: nil}] do
      output = F.ok!(sign(:sign_permission_answer, report, c.holder, %{issued_at: 150}))
      F.ok!(PA.check_envelope(struct!(PA.Envelope, output), expected))
      decoded = F.ok!(PA.decode_proof(output.proof, %{}))
      check(decoded.proof_id == c.permission.proof_id)
    end
  end

  test "omitted options generate time and session proof id without changing the report", %{c: c} do
    before = System.system_time(:second)

    for name <- @signers do
      {report, pid, _opts} = input(c, name)
      output = call(name, [report, {Handle, pid}]) |> F.ok!()

      decoded =
        case name do
          :sign_permission_answer ->
            PA.decode_proof(output.proof, %{})

          :sign_session_proof ->
            V2.decode_proof(output.proof, %{})

          :sign_enforcement_acknowledgment ->
            SB.decode_enforcement_acknowledgment(compact(output), %{})
        end
        |> F.ok!()

      check(decoded.issued_at >= before and decoded.issued_at <= System.system_time(:second))

      if name == :sign_session_proof,
        do: check(is_binary(decoded.proof_id) and byte_size(decoded.proof_id) > 0)
    end
  end

  test "generated typed requests bind every pending request option grant and selector", %{c: c} do
    for n <- 1..32 do
      request = %{
        c.permission.request
        | operation: "write-#{n}",
          session_id: "session:#{n}",
          cast_arguments:
            {:object,
             [
               {"count", {:integer, n}},
               {"nested", {:array, [{:string, "value-#{n}"}, {:boolean, rem(n, 2) == 0}, :null]}}
             ]}
      }

      report = %{c.permission | request: request}
      expected = %{c.permission_expected | request: struct!(PA.Request, request)}
      output = F.ok!(sign(:sign_permission_answer, report, c.holder, %{issued_at: 150}))
      envelope = struct!(PA.Envelope, output)
      facts = F.ok!(PA.check_envelope(envelope, expected))
      check(facts.request_digest == F.ok!(PA.request_digest(expected.request, %{})))

      for changed <- [
            %{expected.request | operation: "changed"},
            %{expected.request | session_id: "other"},
            %{expected.request | cast_arguments: {:object, [{"count", {:integer, n + 1}}]}}
          ] do
        check(PA.check_envelope(envelope, %{expected | request: changed}) == {:error, :invalid})
      end

      check(
        PA.check_envelope(%{envelope | selected_option: "allow-once"}, expected) ==
          {:error, :invalid}
      )

      check(
        PA.check_envelope(envelope, %{expected | allowed_options: ["deny"]}) == {:error, :invalid}
      )

      other_grant =
        F.ok!(
          Adapter.V2.sign_grant(
            %{c.grant_input | grant_id: "urn:example:other:#{n}"},
            {Handle, c.issuer}
          )
        ).grant

      check(PA.check_envelope(%{envelope | grant: other_grant}, expected) == {:error, :invalid})

      excluded = %{
        c.grant_input
        | operations: [
            %V2.Operation{
              name: "ba.acp.permission.approve",
              selectors: [{:equals, ["operation"], {:string, "excluded"}}]
            }
          ]
      }

      excluded_grant = F.ok!(Adapter.V2.sign_grant(excluded, {Handle, c.issuer})).grant

      refused =
        F.ok!(
          sign(:sign_permission_answer, %{report | grant_compact: excluded_grant}, c.holder, %{
            issued_at: 150
          })
        )

      check(PA.check_envelope(struct!(PA.Envelope, refused), expected) == {:error, :invalid})
    end
  end

  test "session proof is ordinary major two and requires both statement digests", %{c: c} do
    output =
      F.ok!(
        sign(:sign_session_proof, c.session, c.holder, %{
          issued_at: 150,
          proof_id: "urn:example:session-proof"
        })
      )

    credentials = struct!(V1.Credentials, output)
    arguments = F.ok!(SB.session_arguments(c.intent, %{}))
    F.ok!(SB.check_session_proof(credentials, c.session_expected))
    F.ok!(V2.check_envelope(credentials, F.generic_expected(c, arguments)))
    {:object, members} = arguments

    check(
      Enum.all?(["bounds_digest", "statement_digest"], fn field ->
        Enum.any?(members, &(elem(&1, 0) == field))
      end)
    )

    for field <- ["bounds_digest", "statement_digest"] do
      incomplete = {:object, Enum.reject(members, &(elem(&1, 0) == field))}

      report = %{
        grant_compact: c.grant,
        invocation_id: F.invocation(),
        operation: "ba.acp.session.create",
        method: "POST",
        target_uri: c.session.target_uri,
        cast_arguments: incomplete,
        nonce: "challenge"
      }

      genuine =
        F.ok!(
          Adapter.V2.sign_report(report, {Handle, c.holder},
            issued_at: 150,
            proof_id: "urn:example:incomplete"
          )
        )

      genuine = struct!(V1.Credentials, genuine)
      F.ok!(V2.check_envelope(genuine, F.generic_expected(c, incomplete)))
      check(SB.check_session_proof(genuine, c.session_expected) == {:error, :invalid})
    end

    for changed <- [
          %{c.intent | bounds_digest: :crypto.hash(:sha256, "other bounds")},
          %{c.intent | statement_digest: :crypto.hash(:sha256, "other statement")},
          %{c.intent | working_directory: "/outside"}
        ] do
      check(
        SB.check_session_proof(credentials, %{c.session_expected | intent: changed}) ==
          {:error, :invalid}
      )
    end
  end

  test "acknowledgment binds raw statement build challenge session invocation coverage and host window",
       %{c: c} do
    output =
      F.ok!(sign(:sign_enforcement_acknowledgment, c.acknowledgment, c.host, %{issued_at: 150}))

    value = compact(output)
    expected = c.acknowledgment_expected
    F.ok!(SB.check_enforcement_acknowledgment(value, expected))

    for {field, changed} <- [
          session_id: "session:other",
          invocation_id: "00000000-0000-4000-8000-000000000002"
        ] do
      check(
        SB.check_enforcement_acknowledgment(value, Map.put(expected, field, changed)) ==
          {:error, :invalid}
      )
    end

    for {field, changed} <- [
          build_identity: "blueprint:other",
          nonce: "other",
          decision_id: "urn:example:other",
          audience: "https://other.example",
          seen_nonces: ["challenge"]
        ] do
      check(
        SB.check_enforcement_acknowledgment(value, %{
          expected
          | statement_context: Map.put(c.statement_expected, field, changed)
        }) == {:error, :invalid}
      )
    end

    changed_statement =
      F.statement(%{c.statement_input | build_identity: "blueprint:other"}, c.issuer)

    changed_expected = %{c.statement_expected | build_identity: "blueprint:other"}
    F.ok!(SB.check_bounds_statement(changed_statement, changed_expected))

    check(
      SB.check_enforcement_acknowledgment(value, %{
        expected
        | bounds_statement: changed_statement,
          statement_context: changed_expected
      }) == {:error, :invalid}
    )

    check(
      SB.check_enforcement_acknowledgment(value, %{
        expected
        | trusted_host: %{expected.trusted_host | public_key: c.issuer_public}
      }) == {:error, :invalid}
    )

    for time <- [89, 210] do
      changed =
        F.ok!(
          sign(:sign_enforcement_acknowledgment, c.acknowledgment, c.host, %{issued_at: time})
        )

      check(SB.check_enforcement_acknowledgment(compact(changed), expected) == {:error, :invalid})
    end

    for field <- [:bounds_digest, :statement_digest] do
      changed =
        F.ok!(
          sign(
            :sign_enforcement_acknowledgment,
            Map.put(c.acknowledgment, field, :crypto.hash(:sha256, "other")),
            c.host,
            %{issued_at: 150}
          )
        )

      check(SB.check_enforcement_acknowledgment(compact(changed), expected) == {:error, :invalid})
    end

    for member <- c.acknowledgment.mechanisms do
      missing = %{c.acknowledgment | mechanisms: List.delete(c.acknowledgment.mechanisms, member)}
      changed = F.ok!(sign(:sign_enforcement_acknowledgment, missing, c.host, %{issued_at: 150}))
      check(SB.check_enforcement_acknowledgment(compact(changed), expected) == {:error, :invalid})
    end

    Handle.mode(c.host, :empty_id)
    Handle.clear_calls(c.host)

    check(
      sign(:sign_enforcement_acknowledgment, c.acknowledgment, c.host, %{issued_at: 150}) ==
        {:error, :invalid_key_handle}
    )

    check(Handle.calls(c.host) == [:key_snapshot])
  end

  defp input(c, :sign_permission_answer), do: {c.permission, c.holder, %{issued_at: 150}}

  defp input(c, :sign_session_proof),
    do: {c.session, c.holder, %{issued_at: 150, proof_id: "urn:example:session-proof"}}

  defp input(c, :sign_enforcement_acknowledgment),
    do: {c.acknowledgment, c.host, %{issued_at: 150}}

  defp sign(name, report, pid, opts), do: call(name, [report, {Handle, pid}, opts])

  defp call(name, args) do
    check(function_exported?(Adapter, name, length(args)), "ACP signer is not implemented")
    apply(Adapter, name, args)
  end

  defp verify(:sign_permission_answer, output, c),
    do: PA.check_envelope(struct!(PA.Envelope, output), c.permission_expected)

  defp verify(:sign_session_proof, output, c),
    do: SB.check_session_proof(struct!(V1.Credentials, output), c.session_expected)

  defp verify(:sign_enforcement_acknowledgment, output, c),
    do: SB.check_enforcement_acknowledgment(compact(output), c.acknowledgment_expected)

  defp producer(:sign_permission_answer, c, bounds),
    do: PA.proof_signing_input(F.permission_proof(c), bounds)

  defp producer(:sign_session_proof, c, bounds),
    do: SB.session_proof_signing_input(F.session_proof(c), bounds)

  defp producer(:sign_enforcement_acknowledgment, c, bounds),
    do: SB.enforcement_acknowledgment_signing_input(F.acknowledgment(c), bounds)

  defp compact(%{proof: proof}), do: proof
  defp compact(%{enforcement_acknowledgment: compact}), do: compact
  defp check(condition, message \\ "ACP contract check failed"), do: assert(condition, message)
end

defmodule BoundedAuthorityReportAdapter.QueryProjectionSignerTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall
  alias BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1, as: Loopback
  alias BoundedAuthorityProtocol.QueryProjection, as: Query
  alias BoundedAuthorityProtocol.QueryProjection.NormalizedQuery
  alias BoundedAuthorityProtocol.{V1, V2}
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.AcpFixtures, as: F
  alias BoundedAuthorityReportAdapter.AcpTestHandle, as: Handle

  @opts %{issued_at: 150, proof_id: "00000000-0000-4000-8000-000000000002"}
  @format "io.bounded-authority/query-projection"

  setup do
    c = F.new(&start_supervised!/1)

    query = %NormalizedQuery{
      resource: "documents",
      field: "find",
      arguments: {:object, [{"count", {:integer, 3}}, {"mode", {:enumeration, "VISIBLE"}}]},
      filter: {:array, [{:string, "true"}]},
      selections: {:array, [{:array, [{:string, "id"}]}]},
      sort: {:array, []},
      page: {:object, []}
    }

    input = %{
      grant_compact: c.grant,
      invocation_id: F.invocation(),
      operation: "record",
      query: query,
      nonce: "challenge"
    }

    %{c: c, input: input}
  end

  test "received artifact bytes verify and match the independent producer and signature", %{
    c: c,
    input: input
  } do
    result = sign(input, c.holder)
    value = F.ok!(result)
    projected = F.ok!(Query.project(input.query, %{}))
    bytes = F.ok!(Query.artifact(projected, %{}))
    check(value.artifact == bytes and value.grant == c.grant)
    received_arguments = F.ok!(Query.decode(value.artifact, %{}))
    check(F.ok!(Query.artifact(received_arguments, %{})) == value.artifact)
    check(received_arguments == F.ok!(Query.project(input.query, %{})))
    digest = F.ok!(Artifact.artifact_digest(value.artifact, %{}))

    proof = %Artifact.Proof{
      holder_public_key: c.holder_public,
      proof_id: @opts.proof_id,
      issued_at: 150,
      nonce: input.nonce,
      invocation_id: input.invocation_id,
      operation: input.operation,
      grant_compact: c.grant,
      cast_arguments: projected,
      artifact_digest: digest,
      artifact_format: @format
    }

    producer = F.ok!(Artifact.proof_signing_input(proof, %{}))
    check(Handle.message_matches?(c.holder, producer.message))
    [_, _, signature] = String.split(value.proof, ".")

    check(
      Handle.signature_matches?(
        c.holder,
        producer.message,
        Base.url_decode64!(signature, padding: false)
      )
    )

    expected = expected(c, input, received_arguments, digest)
    credentials = %V1.Credentials{grant: value.grant, proof: value.proof}
    check(match?({:ok, _}, Artifact.check_envelope(credentials, expected)))

    check(
      Artifact.check_envelope(credentials, %{
        expected
        | artifact_digest: :crypto.hash(:sha256, "changed")
      }) == {:error, :invalid}
    )

    check(sign(input, c.holder, Map.to_list(@opts)) == result)
  end

  test "equivalent descriptors agree while numeric types and omission remain distinct", %{
    c: c,
    input: input
  } do
    {:object, arguments} = input.query.arguments

    same = %{
      input.query
      | arguments: {:object, Enum.reverse(arguments)},
        selections: {:array, [{:array, [{:string, "id"}]}, {:array, [{:string, "id"}]}]}
    }

    first = F.ok!(sign(input, c.holder))
    equivalent = F.ok!(sign(%{input | query: same}, c.holder))
    check(first == equivalent)
    projected = F.ok!(Query.project(input.query, %{}))
    other_projected = F.ok!(Query.project(same, %{}))

    check(
      V2.request_digest("record", projected, %{}) ==
        V2.request_digest("record", other_projected, %{})
    )

    shapes = [
      %{input.query | arguments: {:object, [{"count", {:integer, 3}}]}},
      %{input.query | arguments: {:object, [{"count", {:float, 3.0}}]}},
      %{input.query | arguments: {:object, []}},
      %{input.query | arguments: {:object, [{"count", :null}]}}
    ]

    artifacts = Enum.map(shapes, fn q -> F.ok!(sign(%{input | query: q}, c.holder)).artifact end)
    check(length(Enum.uniq(artifacts)) == 4)
  end

  test "closed shapes options and wrong majors refuse before custody", %{c: c, input: input} do
    alternate = F.alternate_grants(c, &start_supervised!/1)

    invalid = [
      nil,
      [],
      :input,
      Map.put(input, :__struct__, __MODULE__),
      Map.put(input, "query", input.query),
      %{input | query: Map.from_struct(input.query)},
      %{input | nonce: 1},
      %{input | grant_compact: alternate.standard},
      %{input | grant_compact: alternate.elliptic},
      %{input | grant_compact: "invalid"}
    ]

    invalid =
      invalid ++
        Enum.map([:grant_compact, :invocation_id, :operation, :query], &Map.delete(input, &1)) ++
        Enum.map(
          [:cast_arguments, :artifact_digest, :artifact_format, :extra],
          &Map.put(input, &1, "extra")
        ) ++
        Enum.map([:grant_compact, :invocation_id, :operation], &Map.put(input, &1, 4))

    for bad <- invalid do
      Handle.clear_calls(c.holder)
      check(sign(bad, c.holder) == {:error, :invalid_report})
      check(Handle.calls(c.holder) == [])
    end

    for opts <- [
          nil,
          :options,
          [issued_at: 150, issued_at: 151],
          [proof_id: nil],
          [unknown: 1],
          %{bounds: :unbounded},
          %{issued_at: "now"},
          [{"issued_at", 150}],
          %{__struct__: __MODULE__},
          %{bounds: [depth: 1, depth: 2]}
        ] do
      Handle.clear_calls(c.holder)
      check(sign(input, c.holder, opts) == {:error, :invalid_report})
      check(Handle.calls(c.holder) == [])
    end
  end

  test "invalid projection and bounded artifact refusal precede the key snapshot", %{
    c: c,
    input: input
  } do
    for {value, opts} <- [
          {%{input | query: %{input.query | field: ""}}, @opts},
          {%{input | query: Map.put(input.query, :extra, :null)}, @opts},
          {input, Map.put(@opts, :bounds, %{artifact_bytes: 1})}
        ] do
      Handle.clear_calls(c.holder)
      check(sign(value, c.holder, opts) == {:error, {:producer_error, :invalid}})
      check(Handle.calls(c.holder) == [])
    end
  end

  test "wrong key rotation malformed key and callback failures remain closed", %{input: input} do
    for mode <- [
          :wrong_key,
          :rotate,
          :short_signature,
          :noncanonical_scalar,
          :nonce_zero,
          :sign_error,
          {:raise, :sign},
          {:throw, :sign},
          {:exit, :sign}
        ] do
      c = F.new(&start_supervised!/1)
      valid = %{input | grant_compact: c.grant}
      check(match?({:ok, _}, sign(valid, c.holder)))
      Handle.mode(c.holder, mode)
      check(sign(valid, c.holder) == {:error, :signing_failed})
    end

    for mode <- [
          :short_key,
          :weak_key,
          {:raise, :key_snapshot},
          {:throw, :key_snapshot},
          {:exit, :key_snapshot}
        ] do
      c = F.new(&start_supervised!/1)
      Handle.mode(c.holder, mode)
      check(sign(%{input | grant_compact: c.grant}, c.holder) == {:error, :invalid_key_handle})
      check(:sign not in Handle.calls(c.holder))
    end

    pid = start_supervised!({Handle, {[:holder_proof], "elliptic", :p256}})
    check(sign(input, pid) == {:error, :invalid_key_handle})
    check(Handle.calls(pid) == [:key_snapshot])
  end

  test "HTTP loopback and tool-call profiles refuse a query proof", %{c: c, input: input} do
    result = F.ok!(sign(input, c.holder))
    projected = F.ok!(Query.project(input.query, %{}))
    generic = %{F.generic_expected(c, projected) | operation: "record"}
    credentials = %V1.Credentials{grant: result.grant, proof: result.proof}
    check(V2.check_envelope(credentials, generic) == {:error, :invalid})
    check(V1.check_envelope(credentials, generic) == {:error, :invalid})

    check(
      Loopback.check_envelope(credentials, %{generic | target_uri: "http://127.0.0.1:4000/record"}) ==
        {:error, :invalid}
    )

    raw =
      :json.encode(%{
        "jsonrpc" => "2.0",
        "id" => 1,
        "method" => "tools/call",
        "params" => %{
          "name" => "record",
          "arguments" => %{},
          "_meta" => %{
            "io.bounded-authority/capability-authorization" => %{
              "grant" => result.grant,
              "proof" => result.proof
            },
            "io.modelcontextprotocol/protocolVersion" => "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities" => %{}
          }
        }
      })
      |> IO.iodata_to_binary()

    context = %ToolCall.ToolCallContext{
      artifact_format: "io.bounded-authority/mcp-tool-call",
      operation: "record",
      required_capabilities: [],
      transit_metadata_keys: []
    }

    prepared = F.ok!(ToolCall.prepare(raw, context, %{}))
    tool_expected = expected(c, input, prepared.cast_arguments, prepared.artifact_digest)

    check(
      Artifact.check_envelope(prepared.credentials, %{
        tool_expected
        | artifact_format: prepared.artifact_format
      }) == {:error, :invalid}
    )
  end

  test "telemetry exposes only closed metadata", %{c: c, input: input} do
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

    for {options, class} <- [
          {@opts, :ok},
          {nil, :invalid_input},
          {Map.put(@opts, :bounds, %{artifact_bytes: 1}), :producer_error}
        ] do
      _ = sign(input, c.holder, options)
      assert_receive {:event, %{count: 1}, start}
      check(start == %{object: :query_projection})
      assert_receive {:event, measurements, stop}
      check(Map.keys(measurements) == [:duration] and is_integer(measurements.duration))
      check(stop == %{object: :query_projection, result_class: class})
    end
  end

  def event(_event, measurements, metadata, owner) do
    if self() == owner, do: send(owner, {:event, measurements, metadata})
  end

  defp expected(c, input, arguments, digest) do
    %Artifact.ExpectedArtifact{
      trusted_issuer: c.permission_expected.trusted_issuer,
      issuer: c.grant_input.issuer,
      audience: hd(c.grant_input.audiences),
      invocation_id: input.invocation_id,
      operation: input.operation,
      cast_arguments: arguments,
      artifact_digest: digest,
      artifact_format: @format,
      evaluation_time: 150,
      clock_skew: 0,
      proof_max_age: 60,
      nonce: {:required, "challenge"},
      bounds: %{}
    }
  end

  defp sign(input, holder, opts \\ @opts) do
    Code.ensure_loaded!(Adapter)
    check(function_exported?(Adapter, :sign_query_projection, 3))
    Adapter.sign_query_projection(input, {Handle, holder}, opts)
  rescue
    _ -> flunk("query signing did not return a closed result")
  end

  defp check(true), do: :ok
  defp check(_), do: flunk("query signing invariant failed")
end

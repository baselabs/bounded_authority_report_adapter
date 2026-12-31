defmodule BoundedAuthorityReportAdapter.AcpFixtures do
  @moduledoc false
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, as: PA
  alias BoundedAuthorityProtocol.SessionBounds, as: SB
  alias BoundedAuthorityProtocol.{V1, V2, V3}
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.AcpTestHandle, as: Handle

  def new(start_child) do
    issuer =
      start_child.(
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

    holder =
      start_child.(
        {Handle,
         {[
            :holder_proof,
            :loopback_proof,
            :permission_answer_proof,
            :artifact_proof,
            :delegated_grant
          ], "holder", :ed25519}}
      )

    host = start_child.({Handle, {[:enforcement_acknowledgment], "host", :ed25519}})
    issuer_public = ok!(Handle.fixture_public_key(issuer))
    holder_public = ok!(Handle.fixture_public_key(holder))
    host_public = ok!(Handle.fixture_public_key(host))

    grant_input = %{
      issuer: "https://issuer.example",
      grant_id: "urn:example:grant:acp",
      audiences: ["https://agent.example"],
      issued_at: 100,
      not_before: 100,
      expires_at: 200,
      holder_thumbprint: thumbprint(holder_public, V1.Jwk),
      operations:
        for(
          name <- ["ba.acp.permission.approve", "ba.acp.session.create", "record"],
          do: %V2.Operation{name: name, selectors: [:all]}
        )
    }

    grant = ok!(Adapter.V2.sign_grant(grant_input, {Handle, issuer})).grant
    trusted = %V1.TrustedIssuer{key_id: "issuer", public_key: issuer_public}

    request = %{
      operation: "write",
      cast_arguments: {:object, [{"count", {:integer, 3}}]},
      session_id: "session:created"
    }

    permission = %{
      grant_compact: grant,
      proof_id: "urn:example:permission-proof",
      invocation_id: invocation(),
      request: request,
      selected_option: "allow",
      nonce: "challenge"
    }

    permission_expected = %PA.ExpectedAnswer{
      trusted_issuer: trusted,
      issuer: grant_input.issuer,
      audience: hd(grant_input.audiences),
      invocation_id: invocation(),
      request: struct!(PA.Request, request),
      allowed_options: ["allow", "allow-once"],
      evaluation_time: 150,
      clock_skew: 0,
      proof_max_age: 60,
      nonce: {:required, "challenge"},
      bounds: %{}
    }

    policy = %SB.SandboxBounds{
      file_system_roots: [%{"path" => "/work", "mode" => "write"}],
      command_patterns: [%{"executable" => "/work/server", "arguments" => ["serve"]}],
      network_destinations: ["https://tools.example/mcp"],
      publication: %{"broker" => "https://broker.example/publish"}
    }

    statement_input = %SB.BoundsStatement{
      issuer_key_id: "issuer",
      issuer: grant_input.issuer,
      audience: hd(grant_input.audiences),
      build_identity: "blueprint:build",
      nonce: "challenge",
      issued_at: 100,
      not_before: 100,
      expires_at: 200,
      decision_id: "urn:example:decision",
      sandbox_bounds: policy
    }

    statement = statement(statement_input, issuer)
    historical = historical("issuer", issuer_public)

    statement_expected = %SB.ExpectedBoundsStatement{
      trusted_issuer: historical,
      issuer: statement_input.issuer,
      audience: statement_input.audience,
      build_identity: statement_input.build_identity,
      nonce: statement_input.nonce,
      decision_id: statement_input.decision_id,
      evaluation_time: 150,
      clock_skew: 0,
      seen_nonces: [],
      bounds: %{}
    }

    intent = %SB.SessionIntent{
      working_directory: "/work/project",
      roots: policy.file_system_roots,
      tool_servers: [
        %{"name" => "local", "command" => "/work/server", "args" => ["serve"], "env" => []},
        %{
          "type" => "http",
          "name" => "remote",
          "url" => "https://tools.example/mcp",
          "headers" => []
        }
      ],
      bounds_digest: ok!(SB.bounds_digest(policy, %{})),
      statement_digest: :crypto.hash(:sha256, statement)
    }

    session =
      Map.merge(Map.from_struct(intent), %{
        grant_compact: grant,
        invocation_id: invocation(),
        target_uri: "https://agent.example/acp",
        nonce: "challenge"
      })

    session_context =
      struct!(
        SB.SessionContext,
        Map.take(session, [:working_directory, :roots, :tool_servers]) |> Map.put(:bounds, %{})
      )

    session_expected = %SB.ExpectedSession{
      trusted_issuer: trusted,
      issuer: grant_input.issuer,
      audience: hd(grant_input.audiences),
      target_uri: session.target_uri,
      invocation_id: invocation(),
      proof_max_age: 60,
      intent: intent,
      bounds_statement: statement,
      statement_context: statement_expected
    }

    mechanisms =
      for {category, mechanism} <- [
            {"file_system_roots", "filesystem-mediation"},
            {"command_patterns", "process-mediation"},
            {"network_destinations", "network-mediation"},
            {"publication", "publication-broker"}
          ],
          suffix <- ["", if(category == "publication", do: "/broker", else: "/0")],
          do: %{"member" => "/" <> category <> suffix, "mechanism" => mechanism}

    acknowledgment = %{
      bounds_digest: intent.bounds_digest,
      statement_digest: intent.statement_digest,
      invocation_id: invocation(),
      session_id: request.session_id,
      mechanisms: mechanisms
    }

    acknowledgment_expected = %SB.ExpectedAcknowledgment{
      trusted_host: historical("host", host_public),
      invocation_id: invocation(),
      session_id: request.session_id,
      bounds_statement: statement,
      statement_context: statement_expected,
      session_context: session_context
    }

    for pid <- [issuer, holder, host], do: Handle.clear_calls(pid)

    %{
      issuer: issuer,
      holder: holder,
      host: host,
      issuer_public: issuer_public,
      holder_public: holder_public,
      host_public: host_public,
      grant: grant,
      grant_input: grant_input,
      permission: permission,
      permission_expected: permission_expected,
      policy: policy,
      statement: statement,
      statement_input: statement_input,
      statement_expected: statement_expected,
      intent: intent,
      session: session,
      session_expected: session_expected,
      acknowledgment: acknowledgment,
      acknowledgment_expected: acknowledgment_expected,
      historical: historical
    }
  end

  def query do
    %BoundedAuthorityProtocol.QueryProjection.NormalizedQuery{
      resource: "documents",
      field: "find",
      arguments: {:object, []},
      filter: {:array, [{:string, "true"}]},
      selections: {:array, []},
      sort: {:array, []},
      page: {:object, []}
    }
  end

  def invocation, do: "00000000-0000-4000-8000-000000000001"

  def historical(id, public),
    do: %V1.HistoricalPublicKey{key_id: id, public_key: public, valid_from: 90, valid_before: 210}

  def statement(input, issuer) do
    signing = ok!(SB.bounds_statement_signing_input(input, %{}))
    signature = ok!(Handle.fixture_signature(signing.message, issuer))
    ok!(SB.assemble_bounds_statement(signing, signature, %{}))
  end

  def thumbprint(public, module) do
    jwk = ok!(module.encode_public(public, %{}))
    module.thumbprint(jwk, %{}) |> ok!() |> Base.url_decode64!(padding: false)
  end

  def alternate_grants(c, start_child) do
    v1_input = %{
      c.grant_input
      | operations:
          Enum.map(c.grant_input.operations, &struct!(V1.Operation, Map.from_struct(&1)))
    }

    v1 = ok!(Adapter.sign_grant(v1_input, {Handle, c.issuer})).grant
    ec_issuer = start_child.({Handle, {[:grant], "ec-issuer", :p256}})
    ec_holder = start_child.({Handle, {[:holder_proof], "ec-holder", :p256}})
    ec_public = ok!(Handle.fixture_public_key(ec_holder))

    v3_input = %{
      c.grant_input
      | holder_thumbprint: thumbprint(ec_public, V3.EcJwk),
        operations:
          Enum.map(c.grant_input.operations, &struct!(V3.Operation, Map.from_struct(&1)))
    }

    v3 = ok!(Adapter.V3.sign_grant(v3_input, {Handle, ec_issuer})).grant
    %{standard: v1, elliptic: v3, ec_holder: ec_holder, ec_issuer: ec_issuer}
  end

  def permission_proof(c) do
    c.permission
    |> Map.put(:request, struct!(PA.Request, c.permission.request))
    |> Map.merge(%{holder_public_key: c.holder_public, issued_at: 150})
    |> then(&struct!(PA.Proof, &1))
  end

  def session_proof(c) do
    %SB.SessionProof{
      holder_public_key: c.holder_public,
      grant_compact: c.grant,
      proof_id: "urn:example:session-proof",
      invocation_id: invocation(),
      issued_at: 150,
      nonce: "challenge",
      target_uri: c.session.target_uri,
      intent: c.intent
    }
  end

  def acknowledgment(c) do
    struct!(
      SB.EnforcementAcknowledgment,
      Map.merge(c.acknowledgment, %{host_key_id: "host", issued_at: 150})
    )
  end

  def generic_expected(c, arguments) do
    %V1.ExpectedRequest{
      trusted_issuer: c.session_expected.trusted_issuer,
      issuer: c.grant_input.issuer,
      audience: hd(c.grant_input.audiences),
      method: "POST",
      target_uri: c.session.target_uri,
      invocation_id: invocation(),
      operation: "ba.acp.session.create",
      cast_arguments: arguments,
      evaluation_time: 150,
      clock_skew: 0,
      proof_max_age: 60,
      nonce: {:required, "challenge"},
      bounds: %{}
    }
  end

  def ok!({:ok, value}), do: value
  def ok!(_), do: raise("ACP fixture operation failed")
end

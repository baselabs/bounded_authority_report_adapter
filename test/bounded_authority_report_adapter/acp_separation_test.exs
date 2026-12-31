defmodule BoundedAuthorityReportAdapter.AcpSeparationTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
  alias BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1, as: Loopback
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer
  alias BoundedAuthorityProtocol.BudgetWindow.V1, as: Budget
  alias BoundedAuthorityProtocol.ContentAssertion.V1, as: Content
  alias BoundedAuthorityProtocol.Es256
  alias BoundedAuthorityProtocol.RoleAttestation.V1, as: Role
  alias BoundedAuthorityProtocol.SessionBounds, as: SB
  alias BoundedAuthorityProtocol.SignedResponse.V1, as: Response
  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V3
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.AcpFixtures, as: F
  alias BoundedAuthorityReportAdapter.AcpTestHandle, as: Handle

  setup do
    c = F.new(&start_supervised!/1)
    old = existing_profiles(c)
    for profile <- old, do: F.ok!(profile.verify.(profile.compact))
    %{c: c, old: old}
  end

  test "real ACP outputs and existing profile outputs remain separated", %{c: c, old: old} do
    new = acp_profiles(c)
    for profile <- old ++ new, do: F.ok!(profile.verify.(profile.compact))

    for source <- new, target <- old ++ new, source.name != target.name do
      unless source.name == :session and target.name == :standard_two do
        check(target.verify.(source.compact) == {:error, :invalid})
      end
    end

    for source <- old, target <- new do
      check(target.verify.(source.compact) == {:error, :invalid})
    end
  end

  test "each checker rejects re-signed type substitutions with every other field preserved", %{
    c: c,
    old: old
  } do
    profiles = old ++ acp_profiles(c)
    types = Enum.uniq(Enum.map(profiles, &type(&1.compact))) ++ ["ba+unknown"]

    for profile <- profiles do
      own_type = type(profile.compact)
      F.ok!(profile.verify.(retag(profile, own_type)))

      for other <- types, other != own_type do
        check(profile.verify.(retag(profile, other)) == {:error, :invalid})
      end
    end
  end

  defp acp_profiles(c) do
    for name <- [:sign_permission_answer, :sign_session_proof, :sign_enforcement_acknowledgment] do
      check(function_exported?(Adapter, name, 3), "ACP signer is not implemented")
    end

    permission =
      Adapter.sign_permission_answer(
        c.permission,
        {Handle, c.holder},
        %{issued_at: 150}
      )
      |> F.ok!()

    session =
      Adapter.sign_session_proof(
        c.session,
        {Handle, c.holder},
        %{issued_at: 150, proof_id: "urn:example:session-proof"}
      )
      |> F.ok!()

    acknowledgment =
      Adapter.sign_enforcement_acknowledgment(
        c.acknowledgment,
        {Handle, c.host},
        %{issued_at: 150}
      )
      |> F.ok!()

    [
      profile(:permission, permission.proof, c.holder, fn compact ->
        PermissionAnswer.check_envelope(
          %PermissionAnswer.Envelope{grant: c.grant, proof: compact, selected_option: "allow"},
          c.permission_expected
        )
      end),
      profile(:session, session.proof, c.holder, fn compact ->
        SB.check_session_proof(
          %V1.Credentials{grant: c.grant, proof: compact},
          c.session_expected
        )
      end),
      profile(
        :acknowledgment,
        acknowledgment.enforcement_acknowledgment,
        c.host,
        &SB.check_enforcement_acknowledgment(&1, c.acknowledgment_expected)
      )
    ]
  end

  defp existing_profiles(c) do
    grants = F.alternate_grants(c, &start_supervised!/1)
    arguments = {:object, []}

    report = %{
      grant_compact: c.grant,
      invocation_id: F.invocation(),
      operation: "record",
      method: "POST",
      target_uri: c.session.target_uri,
      cast_arguments: arguments,
      nonce: "challenge"
    }

    expected = %{F.generic_expected(c, arguments) | operation: "record"}
    opts = %{issued_at: 150, proof_id: "urn:example:other-proof"}

    standard =
      for {name, signer, verifier, grant, pid, trusted, suite} <- [
            {:standard_one, Adapter, V1, grants.standard, c.holder, expected.trusted_issuer,
             :ed25519},
            {:standard_two, Adapter.V2, V2, c.grant, c.holder, expected.trusted_issuer, :ed25519},
            {:standard_three, Adapter.V3, V3, grants.elliptic, grants.ec_holder,
             %V1.TrustedIssuer{
               key_id: "ec-issuer",
               public_key: F.ok!(Handle.fixture_public_key(grants.ec_issuer))
             }, :p256}
          ] do
        output = F.ok!(signer.sign_report(%{report | grant_compact: grant}, {Handle, pid}, opts))

        checker = fn compact ->
          verifier.check_envelope(%V1.Credentials{grant: grant, proof: compact}, %{
            expected
            | trusted_issuer: trusted
          })
        end

        %{profile(name, output.proof, pid, checker) | suite: suite}
      end

    target = "http://127.0.0.1:4321/report"

    loop =
      F.ok!(
        Adapter.sign_local_loopback_report(
          %{report | grant_compact: grants.standard, target_uri: target},
          {Handle, c.holder},
          opts
        )
      )

    loop_profile =
      profile(:loopback, loop.proof, c.holder, fn compact ->
        Loopback.check_envelope(%V1.Credentials{grant: grants.standard, proof: compact}, %{
          expected
          | target_uri: target
        })
      end)

    artifact_report =
      Map.drop(report, [:method, :target_uri])
      |> Map.merge(%{
        artifact_digest: F.ok!(DetachedArtifact.artifact_digest("artifact", %{})),
        artifact_format: "example"
      })

    artifact = F.ok!(Adapter.sign_detached_artifact(artifact_report, {Handle, c.holder}, opts))

    artifact_expected =
      Map.from_struct(expected)
      |> Map.drop([:method, :target_uri])
      |> Map.merge(Map.take(artifact_report, [:artifact_digest, :artifact_format]))
      |> then(&struct!(DetachedArtifact.ExpectedArtifact, &1))

    artifact_profile =
      profile(:artifact, artifact.proof, c.holder, fn compact ->
        DetachedArtifact.check_envelope(
          %V1.Credentials{grant: c.grant, proof: compact},
          artifact_expected
        )
      end)

    response_input = %{
      iss: c.grant_input.issuer,
      aud: hd(c.grant_input.audiences),
      iat: 150,
      status: 200,
      request_digest: :crypto.hash(:sha256, "request"),
      content: "response",
      context_digest: :crypto.hash(:sha256, "context"),
      provenance: ["example"]
    }

    response =
      F.ok!(Adapter.sign_signed_response(response_input, {Handle, c.issuer})).signed_response

    response_expected = %Response.ExpectedSignedResponse{
      responder: c.historical,
      issuer: response_input.iss,
      audience: response_input.aud,
      request_digest: response_input.request_digest,
      status: 200,
      content: response_input.content,
      context_digest: response_input.context_digest,
      bounds: %{}
    }

    budget_input = %{
      jti: "urn:example:budget-window",
      iss: c.grant_input.issuer,
      aud: hd(c.grant_input.audiences),
      budget: "urn:example:budget",
      unit: "USD",
      grant_digest: F.ok!(Budget.grant_digest(c.grant, %{})),
      allot: 100,
      seq: 1,
      window_start: 100,
      window_end: 200,
      iat: 100,
      nbf: 100,
      exp: 200
    }

    budget = F.ok!(Adapter.sign_budget_window(budget_input, {Handle, c.issuer})).budget_window

    budget_expected = %Budget.ExpectedBudgetWindow{
      attestor: c.historical,
      issuer: budget_input.iss,
      audience: budget_input.aud,
      budget: budget_input.budget,
      unit: budget_input.unit,
      grant_digest: budget_input.grant_digest,
      min_seq: 1,
      max_age: 60,
      now: 150,
      bounds: %{}
    }

    content_input = %{
      jti: "urn:example:assertion",
      iss: c.grant_input.issuer,
      aud: hd(c.grant_input.audiences),
      sub: "urn:example:subject",
      profile: "urn:example:profile",
      profile_digest: :crypto.hash(:sha256, "profile"),
      content_digest: F.ok!(Content.content_digest("content", %{})),
      gen: 1,
      prev: <<0::256>>,
      iat: 100,
      nbf: 100,
      exp: 200
    }

    content =
      F.ok!(Adapter.sign_content_assertion(content_input, {Handle, c.issuer})).content_assertion

    content_expected = %Content.ExpectedContentAssertion{
      attestor: c.historical,
      issuer: content_input.iss,
      audience: content_input.aud,
      subject: content_input.sub,
      profile: content_input.profile,
      profile_digest: content_input.profile_digest,
      content_digest: content_input.content_digest,
      now: 150,
      bounds: %{}
    }

    role_input = %Role.RoleAttestation{
      attestor_key_id: "issuer",
      jti: "urn:example:role",
      key_id: "holder",
      public_key: c.holder_public,
      role: "issuer",
      nbf: 100,
      exp: 200
    }

    signing = F.ok!(Role.attestation_signing_input(role_input, %{}))

    role =
      F.ok!(
        Role.assemble_compact(
          signing,
          F.ok!(Handle.fixture_signature(signing.message, c.issuer)),
          %{}
        )
      )

    role_expected = %Role.ExpectedAttestation{
      attestor: c.historical,
      subject_key_id: "holder",
      subject_public_key: c.holder_public,
      now: 150,
      bounds: %{}
    }

    standard ++
      [
        loop_profile,
        artifact_profile,
        profile(:response, response, c.issuer, &Response.verify_response(&1, response_expected)),
        profile(:budget, budget, c.issuer, &Budget.verify_attestation(&1, budget_expected)),
        profile(:content, content, c.issuer, &Content.verify_assertion(&1, content_expected)),
        profile(:role, role, c.issuer, &Role.verify_attestation(&1, role_expected)),
        profile(
          :bounds,
          c.statement,
          c.issuer,
          &SB.check_bounds_statement(&1, c.statement_expected)
        )
      ]
  end

  defp profile(name, compact, pid, verify),
    do: %{name: name, compact: compact, pid: pid, verify: verify, suite: :ed25519}

  defp type(compact) do
    [header, _, _] = String.split(compact, ".")
    {:object, members} = F.ok!(V1.Json.decode(Base.url_decode64!(header, padding: false), %{}))
    {:string, type} = Map.new(members)["typ"]
    type
  end

  defp retag(profile, type) do
    [header, payload, _] = String.split(profile.compact, ".")
    {:object, members} = F.ok!(V1.Json.decode(Base.url_decode64!(header, padding: false), %{}))

    changed =
      {:object,
       Enum.map(members, fn {key, value} ->
         {key, if(key == "typ", do: {:string, type}, else: value)}
       end)}

    encoded = F.ok!(V1.Jcs.encode(changed, %{})) |> Base.url_encode64(padding: false)
    message = encoded <> "." <> payload
    signature = F.ok!(Handle.fixture_signature(message, profile.pid))

    signature =
      if profile.suite == :p256, do: F.ok!(Es256.normalize_low_s(signature)), else: signature

    public = F.ok!(Handle.fixture_public_key(profile.pid))

    verified =
      if profile.suite == :p256,
        do: Es256.verify_strict(message, signature, public),
        else: BoundedAuthorityProtocol.Ed25519.verify_strict(message, signature, public)

    check(verified)
    message <> "." <> Base.url_encode64(signature, padding: false)
  end

  defp check(condition, message \\ "ACP profile separation failed"),
    do: assert(condition, message)
end

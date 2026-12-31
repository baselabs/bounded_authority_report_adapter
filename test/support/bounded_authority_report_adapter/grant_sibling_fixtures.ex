defmodule BoundedAuthorityReportAdapter.GrantSiblingFixtures do
  @moduledoc false
  alias BoundedAuthorityProtocol.ContentAssertion.V1, as: Content
  alias BoundedAuthorityProtocol.{Delegation, OfflineGrant, V1, V2}
  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.AcpFixtures, as: F
  alias BoundedAuthorityReportAdapter.AcpTestHandle, as: Handle

  def limits do
    %OfflineGrant.Limits{count: 10, currency: "USD", value: 50, window_end: 190, freshness: 60}
  end

  def offline(c) do
    input =
      struct!(OfflineGrant.Grant, Map.merge(c.grant_input, %{key_id: "issuer", limits: limits()}))

    signing = F.ok!(OfflineGrant.grant_signing_input(input, %{}))
    signature = F.ok!(Handle.fixture_signature(signing.message, c.issuer))
    F.ok!(OfflineGrant.assemble_compact(signing, signature, %{}))
  end

  def delegated(c, start_child) do
    holder =
      start_child.(
        {Handle,
         {[
            :holder_proof,
            :loopback_proof,
            :permission_answer_proof,
            :artifact_proof,
            :delegated_grant
          ], "leaf-holder", :ed25519}}
      )

    public = F.ok!(Handle.fixture_public_key(holder))

    input = %{
      parent_compact: c.grant,
      issuer: c.grant_input.issuer,
      grant_id: "urn:example:grant:child",
      audiences: c.grant_input.audiences,
      issued_at: 110,
      not_before: 110,
      expires_at: 190,
      holder_thumbprint: F.thumbprint(public, V1.Jwk),
      operations: [%V2.Operation{name: "record", selectors: [:all]}],
      depth: 1,
      offline: nil
    }

    signing =
      F.ok!(
        Delegation.grant_signing_input(
          struct!(
            Delegation.Grant,
            Map.put(input, :signer_public_key, c.holder_public)
          ),
          %{}
        )
      )

    signature = F.ok!(Handle.fixture_signature(signing.message, c.holder))
    compact = F.ok!(Delegation.assemble_compact(signing, signature, %{}))
    {chain, expected} = chain(c, compact)

    %{
      input: input,
      compact: compact,
      holder: holder,
      public: public,
      chain: chain,
      expected: expected
    }
  end

  def chain(c, compact, withdrawn \\ []) do
    root_digest = :crypto.hash(:sha256, c.grant)
    content = F.ok!(Delegation.withdrawal_content(root_digest, Enum.sort(withdrawn), %{}))
    format = "io.bounded-authority/withdrawal-list"

    assertion = %{
      jti: "urn:example:withdrawal",
      iss: c.grant_input.issuer,
      aud: hd(c.grant_input.audiences),
      sub: Base.url_encode64(root_digest, padding: false),
      profile: format,
      profile_digest: :crypto.hash(:sha256, format),
      content_digest: F.ok!(Content.content_digest(content, %{})),
      gen: 1,
      prev: <<0::256>>,
      iat: 140,
      nbf: 140,
      exp: 180
    }

    signed =
      F.ok!(Adapter.sign_content_assertion(assertion, {Handle, c.issuer})).content_assertion

    chain = %Delegation.Chain{
      grants: [c.grant, compact],
      withdrawal_assertion: signed,
      withdrawal_content: content
    }

    expected = %Delegation.Expected{
      root_keys: [F.historical("issuer", c.issuer_public)],
      issuer: c.grant_input.issuer,
      audience: hd(c.grant_input.audiences),
      max_depth: 4,
      max_withdrawal_age: 60,
      evaluation_time: 150,
      clock_skew: 0,
      bounds: %{}
    }

    {chain, expected}
  end

  def report(grant) do
    %{
      grant_compact: grant,
      operation: "record",
      method: "POST",
      target_uri: "https://agent.example/acp",
      invocation_id: F.invocation(),
      cast_arguments: {:object, []},
      nonce: "challenge"
    }
  end

  def expected(c) do
    %{F.generic_expected(c, {:object, []}) | operation: "record"}
  end
end

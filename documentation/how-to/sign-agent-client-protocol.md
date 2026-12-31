# Sign for the Agent Client Protocol

The [Agent Client Protocol](https://agentclientprotocol.com) (ACP) connects a client, such as an
editor, to an agent. Use this guide to sign three of its steps: a person's answer to a permission
request, the start of a session, and the agent host's statement of how it enforces the session's
limits. It is for Elixir developers who write the client or the agent host.

| Step | Function | Who signs | Custody purpose |
|---|---|---|---|
| Answer a permission request | `sign_permission_answer/3` | Holder that answers | `:permission_answer_proof` |
| Start a session inside signed limits | `sign_session_proof/3` | Holder that starts the session | `:holder_proof` |
| State how the limits are enforced | `sign_enforcement_acknowledgment/3` | Agent host | `:enforcement_acknowledgment` |

The adapter does not choose an option, start a session or install a sandbox. It sends nothing. Your
code places the results in ACP's `_meta`, as the protocol's guides to
[session bounds](https://hexdocs.pm/bounded_authority_protocol/session-bounds.html) and
[permission answers](https://hexdocs.pm/bounded_authority_protocol/permission-answer.html) describe.

Run the [README signing example](../../README.md#sign-one-request) first. The examples continue it in
the same IEx session.

## Issue the grant

The grant must name the ACP operations that the holder may use. It is a contract-major-2 grant.

```elixir
alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer
alias BoundedAuthorityProtocol.{SessionBounds, V2}
alias BoundedAuthorityReportAdapter.V2, as: SignerV2

{:ok, %{grant: agent_grant}} =
  SignerV2.sign_grant(
    %{
      issuer: "https://issuer.example",
      grant_id: "urn:example:grant:agent",
      audiences: ["https://agent.example"],
      issued_at: now,
      not_before: now,
      expires_at: now + 600,
      holder_thumbprint: holder_thumbprint,
      operations: [
        %V2.Operation{name: "ba.acp.permission.approve", selectors: [:all]},
        %V2.Operation{name: "ba.acp.session.create", selectors: [:all]}
      ]
    },
    issuer
  )

{:ok, {_, issuer_public_key, _, _}} = MyApp.DevKey.key_snapshot({:issuer, "issuer-key-1"})
trusted_issuer = %V1.TrustedIssuer{key_id: "issuer-key-1", public_key: issuer_public_key}
invocation_id = "4d5e6f70-8192-4c3d-8e4f-5a6b7c8d9e0f"
```

## Answer a permission request

Sign the exact pending request, not a label or a digest of it. `:selected_option` is the identifier
of the option that the person chose.

```elixir
request = %{
  operation: "write_file",
  cast_arguments: {:object, [{"path", {:string, "/work/notes.txt"}}]},
  session_id: "session:example"
}

{:ok, answer} =
  BoundedAuthorityReportAdapter.sign_permission_answer(
    %{
      grant_compact: agent_grant,
      proof_id: "urn:example:proof:permission-1",
      invocation_id: invocation_id,
      request: request,
      selected_option: "allow-once",
      nonce: "permission-challenge-1"
    },
    holder,
    issued_at: now
  )

envelope = %PermissionAnswer.Envelope{
  grant: answer.grant,
  proof: answer.proof,
  selected_option: answer.selected_option
}

expected_answer = %PermissionAnswer.ExpectedAnswer{
  trusted_issuer: trusted_issuer,
  issuer: "https://issuer.example",
  audience: "https://agent.example",
  invocation_id: invocation_id,
  request: struct!(PermissionAnswer.Request, request),
  allowed_options: ["allow-once", "reject-once"],
  evaluation_time: now,
  clock_skew: 0,
  proof_max_age: 60,
  nonce: {:required, "permission-challenge-1"},
  bounds: %{}
}

{
  match?({:ok, _facts}, PermissionAnswer.check_envelope(envelope, expected_answer)),
  PermissionAnswer.check_envelope(%{envelope | selected_option: "reject-once"}, expected_answer)
}
#=> {true, {:error, :invalid}}
```

`:proof_id` is an input field here, not an option. Leave `:nonce` out when the host sent none.

## Start a session inside signed limits

An issuer signs a bounds statement that names the folders, commands and network destinations a
session may use. This package does not sign that statement. The issuer signs it through the
protocol package. The example uses a temporary key for it.

```elixir
{policy_public_key, policy_private_key} = :crypto.generate_key(:eddsa, :ed25519)

policy = %SessionBounds.SandboxBounds{
  file_system_roots: [%{"path" => "/work", "mode" => "write"}],
  command_patterns: [],
  network_destinations: [],
  publication: nil
}

{:ok, statement_input} =
  SessionBounds.bounds_statement_signing_input(
    %SessionBounds.BoundsStatement{
      issuer_key_id: "policy-key-1",
      issuer: "https://issuer.example",
      audience: "https://agent.example",
      build_identity: "blueprint:example",
      nonce: "session-challenge-1",
      issued_at: now,
      not_before: now,
      expires_at: now + 600,
      decision_id: "urn:example:decision:1",
      sandbox_bounds: policy
    },
    %{}
  )

statement_signature =
  :crypto.sign(:eddsa, :none, statement_input.message, [policy_private_key, :ed25519])

{:ok, statement} =
  SessionBounds.assemble_bounds_statement(statement_input, statement_signature, %{})

{:ok, bounds_digest} = SessionBounds.bounds_digest(policy, %{})
statement_digest = :crypto.hash(:sha256, statement)
```

The holder signs the settings that the session will start with. Both digests are raw 32-byte
values. The nonce is the statement's nonce.

```elixir
session_settings = %{
  working_directory: "/work",
  roots: [%{"path" => "/work", "mode" => "write"}],
  tool_servers: []
}

{:ok, session} =
  BoundedAuthorityReportAdapter.sign_session_proof(
    Map.merge(session_settings, %{
      grant_compact: agent_grant,
      invocation_id: invocation_id,
      target_uri: "https://agent.example/acp",
      bounds_digest: bounds_digest,
      statement_digest: statement_digest,
      nonce: "session-challenge-1"
    }),
    holder,
    issued_at: now
  )

statement_context = %SessionBounds.ExpectedBoundsStatement{
  trusted_issuer: %V1.HistoricalPublicKey{
    key_id: "policy-key-1",
    public_key: policy_public_key,
    valid_from: now - 60,
    valid_before: now + 3_600
  },
  issuer: "https://issuer.example",
  audience: "https://agent.example",
  build_identity: "blueprint:example",
  nonce: "session-challenge-1",
  decision_id: "urn:example:decision:1",
  evaluation_time: now,
  clock_skew: 0,
  seen_nonces: [],
  bounds: %{}
}

intent =
  struct!(
    SessionBounds.SessionIntent,
    Map.merge(session_settings, %{
      bounds_digest: bounds_digest,
      statement_digest: statement_digest
    })
  )

expected_session = %SessionBounds.ExpectedSession{
  trusted_issuer: trusted_issuer,
  issuer: "https://issuer.example",
  audience: "https://agent.example",
  target_uri: "https://agent.example/acp",
  invocation_id: invocation_id,
  proof_max_age: 60,
  intent: intent,
  bounds_statement: statement,
  statement_context: statement_context
}

session_credentials = %V1.Credentials{grant: session.grant, proof: session.proof}

{
  match?({:ok, _}, SessionBounds.check_session_proof(session_credentials, expected_session)),
  SessionBounds.check_session_proof(session_credentials, %{
    expected_session
    | intent: %{intent | working_directory: "/home"}
  })
}
#=> {true, {:error, :invalid}}
```

The host always uses `check_session_proof/2`. `BoundedAuthorityProtocol.V2.check_envelope/2` accepts
the same proof but does not check the statement, the digests or the limits.

## State how the limits are enforced

The host applies the limits first. Then it signs one mechanism for each part of the policy, with its
own key.

```elixir
agent_host = {MyApp.DevKey, {:host, "agent-host-key-1"}}

{:ok, %{enforcement_acknowledgment: acknowledgment}} =
  BoundedAuthorityReportAdapter.sign_enforcement_acknowledgment(
    %{
      bounds_digest: bounds_digest,
      statement_digest: statement_digest,
      invocation_id: invocation_id,
      session_id: "session:example",
      mechanisms: [
        %{"member" => "/file_system_roots", "mechanism" => "filesystem-mediation"},
        %{"member" => "/file_system_roots/0", "mechanism" => "filesystem-mediation"},
        %{"member" => "/command_patterns", "mechanism" => "deny-all"},
        %{"member" => "/network_destinations", "mechanism" => "deny-all"},
        %{"member" => "/publication", "mechanism" => "deny-all"}
      ]
    },
    agent_host,
    issued_at: now
  )

{:ok, {_, host_public_key, _, _}} = MyApp.DevKey.key_snapshot({:host, "agent-host-key-1"})

expected_acknowledgment = %SessionBounds.ExpectedAcknowledgment{
  trusted_host: %V1.HistoricalPublicKey{
    key_id: "agent-host-key-1",
    public_key: host_public_key,
    valid_from: now - 60,
    valid_before: now + 3_600
  },
  invocation_id: invocation_id,
  session_id: "session:example",
  bounds_statement: statement,
  statement_context: statement_context,
  session_context:
    struct!(SessionBounds.SessionContext, Map.put(session_settings, :bounds, %{}))
}

{
  match?(
    {:ok, _},
    SessionBounds.check_enforcement_acknowledgment(acknowledgment, expected_acknowledgment)
  ),
  SessionBounds.check_enforcement_acknowledgment(acknowledgment, %{
    expected_acknowledgment
    | session_id: "session:other"
  })
}
#=> {true, {:error, :invalid}}
```

The signature shows that the host made the statement. It does not show that the sandbox works.
The client checks the acknowledgment before it sends work.

## What to handle

| Result | What to do |
|---|---|
| `:invalid_report` | Fix a missing, unexpected or wrongly typed field or option, or use a contract-major-2 grant. Digests are raw bytes, not hexadecimal text. |
| `{:producer_error, :invalid}` | Fix a value that the protocol refuses, such as a relative path, an all-zero digest or an unknown mechanism. |
| `:invalid_key_handle` | Allow the purpose from the first table on this key version. These functions need an Ed25519 key. |

The input maps accept only the documented atom keys. [Errors](../topics/reference/errors.md) lists
every result, and the [ACP notebook](../tutorials/notebooks/agent-client-protocol.livemd) runs the
flow with keys in a separate process.

# Files, queries and responses

Use this guide to sign something other than an ordinary HTTP request: a file or message, the query
that a client will run, a response, or the last entry of a delegated task. It is for Elixir
developers who write a client, a service or an agent host.

Run the [README signing example](../../README.md#sign-one-request) first. The examples continue it in
the same IEx session.

| You want to sign | Function | Who signs | Custody purpose |
|---|---|---|---|
| A file or message, under a grant | `sign_detached_artifact/3` | Holder | `:artifact_proof` |
| The query that a client will run, under a grant | `sign_query_projection/3` | Holder | `:artifact_proof` |
| The response to one request | `sign_signed_response/3` | Responder | `:signed_response` |
| The result of a delegated task | `sign_terminal_receipt/3` | Host that ran the task | `:federation_envelope` |

## Sign a file or message

The proof covers the digest of the exact bytes and the arguments that your host reads from them. The
grant is a contract-major-2 grant, so it can limit a number in the file.

```elixir
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
alias BoundedAuthorityProtocol.{QueryProjection, V2}
alias BoundedAuthorityReportAdapter.V2, as: SignerV2

{:ok, %{grant: records_grant}} =
  SignerV2.sign_grant(
    %{
      issuer: "https://issuer.example",
      grant_id: "urn:example:grant:records",
      audiences: ["https://records.example"],
      issued_at: now,
      not_before: now,
      expires_at: now + 3600,
      holder_thumbprint: holder_thumbprint,
      operations: [
        %V2.Operation{
          name: "record_measurement",
          selectors: [{:lte, ["celsius"], {:integer, 25}}]
        },
        %V2.Operation{name: "query", selectors: [{:equals, ["resource"], {:string, "records"}}]}
      ]
    },
    issuer
  )

artifact = ~s({"celsius":21})
{:ok, arguments} = V1.Json.decode(artifact)
{:ok, digest} = DetachedArtifact.artifact_digest(artifact, %{})

{:ok, signed_file} =
  BoundedAuthorityReportAdapter.sign_detached_artifact(
    %{
      grant_compact: records_grant,
      invocation_id: "1b2c3d4e-5f60-4a1b-8c2d-3e4f5a6b7c8d",
      operation: "record_measurement",
      cast_arguments: arguments,
      artifact_digest: digest,
      artifact_format: "urn:example:measurement-json:v1"
    },
    holder,
    issued_at: now
  )

{:ok, {_, issuer_public_key, _, _}} = MyApp.DevKey.key_snapshot({:issuer, "issuer-key-1"})

expected_file = %DetachedArtifact.ExpectedArtifact{
  trusted_issuer: %V1.TrustedIssuer{key_id: "issuer-key-1", public_key: issuer_public_key},
  issuer: "https://issuer.example",
  audience: "https://records.example",
  invocation_id: "1b2c3d4e-5f60-4a1b-8c2d-3e4f5a6b7c8d",
  operation: "record_measurement",
  cast_arguments: arguments,
  artifact_digest: digest,
  artifact_format: "urn:example:measurement-json:v1",
  evaluation_time: now,
  clock_skew: 0,
  proof_max_age: 300,
  nonce: :not_required,
  bounds: %{}
}

credentials = %V1.Credentials{grant: signed_file.grant, proof: signed_file.proof}
{:ok, changed_digest} = DetachedArtifact.artifact_digest(artifact <> "\n", %{})

{
  match?({:ok, _facts}, DetachedArtifact.check_envelope(credentials, expected_file)),
  DetachedArtifact.check_envelope(credentials, %{expected_file | artifact_digest: changed_digest})
}
#=> {true, {:error, :invalid}}
```

For a large file, compute the digest in parts with `DetachedArtifact.artifact_digest_init/1`,
`artifact_digest_update/2` and `artifact_digest_final/1`.

This function does not compare the grant with the file. Unlike `sign_report/3`, it signs with a grant
that has expired or names another holder or operation, and the receiver then refuses the pair. It
accepts contract-major-2 and offline grants, not delegated grants.

## Sign the query that a client will run

A query can change between the text that a person wrote and the query that the engine runs. Resolve
names, defaults and types first, then sign the result. The function returns the exact bytes to send
with the grant and proof.

```elixir
query = %QueryProjection.NormalizedQuery{
  resource: "records",
  field: "search",
  arguments: {:object, []},
  filter: {:array, [{:string, "true"}]},
  selections: {:array, [{:array, [{:string, "id"}]}]},
  sort: {:array, []},
  page: {:object, []}
}

{:ok, signed_query} =
  BoundedAuthorityReportAdapter.sign_query_projection(
    %{
      grant_compact: records_grant,
      invocation_id: "2c3d4e5f-6071-4b2c-9d3e-4f5a6b7c8d9e",
      operation: "query",
      query: query
    },
    holder,
    issued_at: now
  )

{:ok, projection} = QueryProjection.decode(signed_query.artifact, %{})
{:ok, query_digest} = DetachedArtifact.artifact_digest(signed_query.artifact, %{})

{:ok, query_facts} =
  DetachedArtifact.check_envelope(
    %V1.Credentials{grant: signed_query.grant, proof: signed_query.proof},
    %{
      expected_file
      | invocation_id: "2c3d4e5f-6071-4b2c-9d3e-4f5a6b7c8d9e",
        operation: "query",
        cast_arguments: projection,
        artifact_digest: query_digest,
        artifact_format: "io.bounded-authority/query-projection"
    }
  )

query_facts.authorization
#=> :not_evaluated
```

Before it runs the query, the receiver projects its own final query and requires the same bytes. See
the protocol's [query guide](https://hexdocs.pm/bounded_authority_protocol/query-projection.html).

## Sign a response

The responder signs the status, the content and digests of the request and its context. Pass the
content itself. The protocol package computes its digest. The example in
`BoundedAuthorityReportAdapter.sign_signed_response/3` signs and verifies one response and shows that
changed content is refused.

- Define the request digest so that it identifies one request that you authenticated. Sign at most one
  final response for each request digest.
- Use the content before any content coding, such as gzip.
- Give the responder its own key version that allows only `:signed_response`.

A signed response grants nothing, and it does not show that it is recent.

## Close a delegated task

An Agent Blueprint Protocol federation envelope records a task that one agent ran for another.
`sign_terminal_receipt/3` signs the entry that closes it. Your host builds the envelope with the
[`agent_blueprint_protocol`](https://hex.pm/packages/agent_blueprint_protocol) package, passes its
content digest here, adds the returned entry to the envelope's `signatures` list and checks the result
with that package.

```elixir
task_host = {MyApp.DevKey, {:host, "task-host-key-1"}}
content_digest = :crypto.hash(:sha256, "the canonical envelope without signatures")
tagged_digest = "sha-256:" <> Base.url_encode64(content_digest, padding: false)

{:ok, %{signature: {:object, members}}} =
  BoundedAuthorityReportAdapter.sign_terminal_receipt(
    %{content_digest: tagged_digest},
    task_host,
    issued_at: now
  )

{Enum.map(members, &elem(&1, 0)),
 BoundedAuthorityReportAdapter.sign_terminal_receipt(%{content_digest: tagged_digest}, holder)}
#=> {["protected", "signed_attributes", "signature"], {:error, :invalid_key_handle}}
```

The host owns the task's state. Sign one final outcome for each task.

## What to handle

| Result | What to do |
|---|---|
| `:invalid_report`, `:invalid_signed_response` or `:invalid_terminal_receipt` | Fix a missing, unexpected or wrongly typed field or option. `:invalid_report` also means the wrong kind of grant. |
| `{:producer_error, :invalid}` | Fix a value that the protocol refuses, such as a digest that is not 32 bytes or a query that it cannot express. |
| `:invalid_key_handle` | Allow the purpose from the table above on this key version, or fix the handle. |

[Errors](../topics/reference/errors.md) lists every result. The
[files, queries and responses notebook](../tutorials/notebooks/files-queries-and-responses.livemd)
runs all four functions.

# Cheatsheet

Use this reference to find the signing entry point, custody requirement or host check
for a task.

| Task | Entry point / requirement |
|---|---|
| Sign holder request | `BoundedAuthorityReportAdapter.sign_report/3`; preserve grant, return grant and proof. |
| Sign issuer grant | `BoundedAuthorityReportAdapter.sign_grant/3`; the snapshot allows `:grant`. |
| Sign anchor / rotation | `sign_anchor/3` / `sign_key_transition/3`; immutable `key_snapshot/1`. |
| Sign content | `sign_content_assertion/3`; exact content digest, explicit profile and lineage. |
| Limit a number in a grant | `BoundedAuthorityReportAdapter.V2.sign_grant/3` with `:lte` or `:gte`; sign requests with `V2.sign_report/3`. |
| Allow offline use | `sign_offline_grant/3`; the accepting host counts uses. |
| Pass on part of a grant | `sign_delegated_grant/3` with the parent holder's handle. |
| State spending limits | `sign_budget_assertion/3` or `sign_budget_window/3`; the issuer keeps the ledger. |
| Sign a file or a query | `sign_detached_artifact/3` or `sign_query_projection/3`. |
| Sign a response | `sign_signed_response/3` with the responder's own key. |
| Sign for the Agent Client Protocol | `sign_permission_answer/3`, `sign_session_proof/3`, `sign_enforcement_acknowledgment/3`. |
| Close a delegated task | `sign_terminal_receipt/3`; the host owns the task's state. |
| Use ES256 | Explicit `BoundedAuthorityReportAdapter.V3` module; raw 64-byte signature. |
| Use loopback | Explicit `sign_local_loopback_report/3`; mandatory server challenge. |
| Compute thumbprint | `public_key_thumbprint/1` returns `{:ok, <<_::256>>}` or `{:error, :invalid}`. |
| Diagnose handle | Doctor `check/3` or `check/4`; inspect fatal/advisory lists, not message wording. |
| Observe signing | Attach to signing start/stop; only object and result class as metadata. |
| Execute request | Host authenticates, verifies/binds, authorizes, checks live revocation, atomically admits and executes. |

All signing options accept a map or unique-key keyword list; absent options mean `%{}`.
Unknown keys, nil and malformed values fail closed. Use [errors](errors.md),
[custody](../concepts/key-custody.md) and [operations](../../how-to/operations.md) for the complete contract.

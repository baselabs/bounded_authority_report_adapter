# Usage rules

Follow these rules when integrating an Elixir signer or reviewing code that uses it. See
[Compatibility](documentation/topics/reference/compatibility.md) for supported releases
and [Getting started](documentation/tutorials/getting-started.md) for a runnable exchange.

1. Keep private bytes behind the custody callbacks. Pass an opaque handle such as
   `{MyApp.Custody, "key-version-1"}`. Passing `{MyApp.Custody, private_key_bytes}`
   exposes the key. Bound remote calls in the handle.
2. Use one immutable key version for identity and signing. Return the key ID, public key,
   allowed purposes and immutable version reference from a single `key_snapshot/1` read.
   Resolving a moving alias again in `sign/3` can sign with a different key.
3. Check purpose in custody before using a key. Require that the version allows
   `purpose` and that `BoundedAuthorityReportAdapter.Custody.purpose/1` returns
   `{:ok, purpose}` for the exact message. Accepting `:grant` from the caller alone
   skips the byte check. Keep grant keys in issuer custody and configure receiver trust
   independently. When policy requires issuer-role evidence, supply `:role_attestation`
   to `sign_grant/3` for Ed25519 or to `BoundedAuthorityReportAdapter.V3.sign_attested_grant/3`
   for ES256. See [grants and roles](documentation/topics/concepts/grants-and-roles.md#an-attested-issuer-role).
4. Sign the exact typed request authorized by the grant. Use the named holder and
   operation, honor its selectors, and derive `cast_arguments` with
   `BoundedAuthorityProtocol.V1.Json.decode/2` from the bytes you send. Passing a raw
   Elixir map fails the protocol's type check. Set `:issued_at` when needed for
   offline signing, at or after `nbf` and before `exp`.
5. Enforce admission in the receiver. Verify with the protocol, bind the holder thumbprint
   to authenticated identity, check policy and live revocation, and reserve nonce and
   invocation IDs atomically before an effect. Executing immediately after
   `{:ok, facts}` skips those checks. See
   [Framework integration](documentation/how-to/framework-integration.md).
6. Select the contract major and profile explicitly. Use `BoundedAuthorityReportAdapter.V2`
   for Ed25519 grants that limit a number, `BoundedAuthorityReportAdapter.V3` for ES256 and
   `sign_local_loopback_report/3` for an Ed25519 development listener.
   Supply a literal loopback target and listener-issued nonce. Routing a proof by an
   untrusted request header lets the sender choose the verifier.
7. Sign approvals through `sign_action_approval/3`. The host supplies approval
   requirements and eligible roles for the exact request revision. Passing the approval
   profile to `sign_content_assertion/3` returns `:invalid_content_assertion`. For a general
   assertion, supply exact content digests and the context and lineage checked by the relying
   service. See [Content assertions](documentation/topics/concepts/content-assertions.md).
8. Keep state in the host. `sign_offline_grant/3`, `sign_budget_assertion/3` and
   `sign_budget_window/3` sign limits and count nothing. Raise the budget sequence in the
   issuer's ledger, and reserve offline uses in durable storage at the accepting host. Give
   responders and agent hosts their own keys. See
   [Offline use, delegation and budgets](documentation/how-to/offline-delegation-and-budgets.md).
9. Verify each profile with its own function. Checking a session proof with
   `BoundedAuthorityProtocol.V2.check_envelope/2` skips the bounds statement. Use
   `BoundedAuthorityProtocol.SessionBounds.check_session_proof/2`. See
   [Sign for the Agent Client Protocol](documentation/how-to/sign-agent-client-protocol.md).
10. Keep failures and telemetry value-free. Alert on the stop event with
   `result_class: :signing_failed`. Logging key IDs, messages, inputs or handle
   references exposes those values. See [Errors](documentation/topics/reference/errors.md)
   and [Signing telemetry](documentation/topics/reference/telemetry.md).
11. Use a caller-owned production handle. Check the deployed handle with the
   [doctor](documentation/how-to/operations.md#deploy-and-preflight).
   Using an in-memory demonstration handle puts private keys in the application process.
12. Review the protocol changelog before changing your application's lockfile. Require a
    release in the supported range and run integration checks. Treating another package's
    release checks as evidence for your own deployment leaves its boundary untested.

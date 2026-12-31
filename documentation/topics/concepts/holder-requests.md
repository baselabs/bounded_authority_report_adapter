# Holder requests

Use this guide when an Elixir agent needs to bind an issuer grant to a request. The proof
binds the holder key, operation, method, endpoint, typed arguments, invocation ID, nonce
and time. The adapter signs the proof and preserves the supplied grant. Start with
[the tutorial](../../tutorials/getting-started.md) for a complete exchange.

## Typed arguments and transport

Decode raw request bytes with `BoundedAuthorityProtocol.V1.Json.decode/2` before signing.
The receiver decodes the bytes it receives and executes those verified typed values.
Whitespace that decodes to the same JSON value has the same binding; a changed value
fails. Never verify an input then execute a differently cast map. Exact-byte content
identity belongs to [content assertions](content-assertions.md).

The target URI is an already canonical configured endpoint, never a client-supplied Host
header. Choose the contract-major and accepted profile at boot. Use `sign_report/3` in the root
module for major 1, in `BoundedAuthorityReportAdapter.V2` for major 2, offline and delegated
grants, and in `BoundedAuthorityReportAdapter.V3` for [ES256](key-custody.md#signature-suites).
A fresh proof cannot authorize a wider operation than the issuer's grant.

To sign something other than an HTTP request, see
[files, queries and responses](../../how-to/files-queries-and-responses.md).

## Execution identity

Generate a canonical lowercase dashed UUID for each invocation. Retries reuse that id and
consult the host execution record; changing the nonce or proof must not repeat an effect.
Pure verification retains nothing. The host reserves nonce and invocation replay identities
atomically after identity, policy and revocation checks, as described in
[framework integration](../../how-to/framework-integration.md#11-complete-host-admission-before-any-effect).

Run the [holder request notebook](../../tutorials/notebooks/holder-request.livemd) for successful
verification, changed-context refusal, another holder and malformed input.

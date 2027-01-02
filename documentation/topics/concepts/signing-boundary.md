# Signing and authority boundaries

Use this guide to decide where signing, verification and authorization belong in a
Bounded Authority Protocol integration. The protocol package defines the wire contract
and verification. This adapter turns its signing inputs into compact signed objects
through caller-owned key handles.

## What the receiving service checks

A verifying service receives a grant and holder proof bound to a request. The pure
protocol verifier checks signatures, signed scope and exact request binding against
caller-supplied trusted keys and expected context. It returns facts, not permission.
Verification is never authorization. The service uses those facts as input to admission.

The verifying service's authorization policy decides whether those facts permit execution.
That policy also requires authenticated identity binding, trusted-key selection, live
revocation checks and atomic replay reservation. Transport authentication identifies the
presenter. Policy determines which effects that identity may execute.

A captured transport credential alone cannot create a valid holder signature or bind an
existing proof to different request bytes. A captured complete envelope still requires
the service's replay protection.

## What the adapter signs

| Object | Root (Ed25519, major 1) | `V2` (Ed25519, major 2) | `V3` (ES256, major 3) |
|---|---|---|---|
| Grants, holder proofs, boundary anchors, key transitions | yes | yes | yes |
| Content assertions, action approvals | yes | no | yes |
| Local-loopback proofs | yes | no | no |

The root module also signs objects that belong to one profile, always with Ed25519 keys:

- offline grants, delegated grants, budget assertions and budget windows
  ([guide](../../how-to/offline-delegation-and-budgets.md));
- proofs over files and queries, signed responses and terminal receipts
  ([guide](../../how-to/files-queries-and-responses.md));
- Agent Client Protocol permission answers, session proofs and enforcement acknowledgments
  ([guide](../../how-to/sign-agent-client-protocol.md)).

Each function documents its fields, options, key-handle callbacks, result and closed errors.

For a request envelope, `sign_report/3`:

1. Receives an issuer-signed grant and request fields from the caller.
2. Builds the holder proof binding the grant, method, target URI, invocation id,
   operation, tagged arguments and nonce.
3. Calls the protocol's signing-input producer for the exact bytes to sign.
4. Signs through the holder's key handle, then checks the signature against that
   handle's public key.
5. Assembles the compact proof through the protocol package with the same bounds.
6. Returns the unchanged grant and the new proof.

Grant signing is a separate issuer-side operation, `sign_grant/3`, whose handle must
allow `:grant` on the immutable version returned by `key_snapshot/1`. Custody checks
allowed purposes against the exact message on every path. Grant signing can require an
[issuer role attestation](grants-and-roles.md#an-attested-issuer-role). Content assertions
bind content digests and context without granting authority or interpreting the content.

## What the application owns

The adapter signs; the pure protocol package verifies. The adapter's signature self-check
and optional role-attestation gate protect signing output. They do not implement the
verifying service's authorization policy.

Grant issuance, trusted-key discovery, live revocation, replay reservation and execution
belong to stateful applications. Key custody and rotation belong to the caller's
custodian. The adapter does not contact an authority service, transport requests or
persist results.

## Roles

| Role | Component | Key access | Responsibility |
|---|---|---|---|
| Issuer | Authority service | Issuer custody | Issues and revokes grants; can call this adapter to sign them. |
| Holder | Calling agent and this signer | Holder custody through a key handle | Signs request proofs and delegated grants without exposing its private key. |
| Responder or agent host | Service or agent host and this signer | Its own custody through a key handle | Signs responses, enforcement acknowledgments and terminal receipts. |
| Pure verifier | Public protocol package | Caller-supplied trusted public keys | Returns cryptographic and contextual facts about signed objects. |
| Verifying service | Consuming application | Trusted public keys and live policy state | Binds identity, reserves replay, checks revocation and applies authorization policy. |

The holder proof follows the proof-of-possession model of
[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449). The protocol supplies canonical bytes
and verification; this adapter supplies signing; services supply operational authority.

## Boundary anchors

A boundary anchor is a signed checkpoint naming a chain, sequence and hash. A holder
can verify it with `BoundedAuthorityProtocol.V1.verify_historical_anchor/3` before advancing
local state. Use [Anchors and rotation](../../how-to/anchors-and-rotation.md) to sign one.
Choosing whether to use anchors and trusting a historical key are application decisions.

## Custody and protocol guarantees

- Private keys remain in caller custody. The adapter receives public keys and signatures
  through callbacks; production handle terms identify keys rather than containing them.
- Canonical bytes come from the protocol's producers and assembler. Independent
  conformance vectors, including exact-byte comparisons, qualify the output.
- This package follows the [stability contract](../../how-to/upgrading.md#stability-contract).
  See [Compatibility](../reference/compatibility.md) for dependency roles and requirements.

## Related protocols

[Agent Blueprint Protocol](https://github.com/baselabs/agent_blueprint_protocol) describes
an agent and its declared limits. [Charter Agreement Protocol](https://github.com/baselabs/charter_agreement_protocol)
records which agreement is in force. [Bounded Authority Protocol](https://github.com/baselabs/bounded_authority_protocol)
binds an agent's exact request to an issuer grant. [RequestSeal](https://github.com/baselabs/request_seal)
binds signed HTTP messages to a key.

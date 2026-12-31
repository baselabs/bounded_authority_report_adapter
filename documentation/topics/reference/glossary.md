# Glossary

Use this reference to look up the terms used by the adapter and its integration guides.

| Term | Meaning |
|---|---|
| Grant | Issuer-signed constraints binding operations and context to a holder public-key thumbprint. |
| Holder proof | Holder signature over a grant and expected request binding. |
| Envelope | Unchanged issuer grant plus holder proof; not an execution credential. |
| Handle | Callback module plus opaque reference into caller-owned custody. |
| Signing purpose | The key use identified by the exact message bytes and allowed on an immutable key version. |
| Trusted issuer | Public key and context enrolled by the verifier's host through its trust model. |
| Facts | Pure verification evidence against supplied trust and context, with no live authorization. |
| Invocation | Host execution identity that remains stable across retries and fresh proofs. |
| Nonce | Proof/challenge replay identity whose successful consumption the host records atomically. |
| Anchor | Signed consumption-chain boundary evidence; no live replay reservation. |
| Key transition | Historical key lineage evidence; not automatic rotation or revocation. |
| Content assertion | Signature binding an exact content digest and lineage to expected context. |
| Offline grant | Issuer grant that also limits use while the issuer is out of reach. |
| Delegated grant | Link in which a holder passes a smaller share of its grant to another holder. |
| Budget assertion | Issuer statement of the ceiling and the total spent under one grant. |
| Budget window | Issuer allotment to one service for one time window, without the total. |
| Detached artifact | File or message whose exact bytes a holder proof covers. |
| Bounds statement | Issuer-signed limits for one agent session. |
| Enforcement acknowledgment | Agent host's signed statement of how it applies a session's limits. |
| Terminal receipt | Signed entry that closes a delegated task in a federation envelope. |
| Contract major | Explicit suite/wire contract: Ed25519 majors 1 and 2, or ES256 major 3. |
| ES256 | ECDSA on P-256 using SHA-256 and canonical low-S raw signatures on the wire. |

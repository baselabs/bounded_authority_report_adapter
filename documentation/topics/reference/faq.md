# FAQ

Use this reference to answer common questions about signing, custody and host admission.

## Is a verified envelope authorization?

No. Facts have `authorization: :not_evaluated`. The host owns policy, identity binding,
current revocation, replay admission and execution. See [framework integration](../../how-to/framework-integration.md).

## Does the adapter verify anything?

It self-verifies each signature it produces against the resolved public key and can verify
an Ed25519 issuer-role attestation. It is not a general credential verifier; the protocol
package supplies that API.

## How does a key get permission to sign grants?

Custody assigns `:grant` to the immutable issuer key version. Receivers configure issuer
trust independently. The Ed25519 signer can also check an issuer role attestation against
an explicitly trusted attestor.

## Do single-use challenges prevent interception?

They allow only one consumption. An interceptor can arrive first and deny the legitimate
sender. Use authenticated confidential transport and appropriate local isolation.

## Which contract-major should I use?

Use the one that your receiver accepts. Choose major 2 when a grant must limit a number or when
you sign files, queries, delegation or agent sessions. Choose major 3 for P-256 keys. The adapter
never reads the major from a credential. See [Compatibility](compatibility.md).

## Does the adapter count spending or offline uses?

No. It signs limits and totals that you supply. The issuer keeps the ledger. The accepting host
counts uses in durable storage. See
[offline use, delegation and budgets](../../how-to/offline-delegation-and-budgets.md).

## Are all errors atoms?

No. Signing errors include atoms and `{:producer_error, :invalid}`. The thumbprint helper
returns `{:error, :invalid}`. Doctor helpers return reports or strings/nil; see [errors](errors.md).

## Can I put private bytes in the opaque handle?

Do not. Opaque means the adapter does not inspect the reference, not that it secures key
bytes in that reference. Use an immutable reference to custody behind callbacks.

## Where are the upgrade steps?

Follow the [upgrading guide](../../how-to/upgrading.md) for the release boundaries you cross.

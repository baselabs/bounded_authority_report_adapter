# Content assertions

Use this guide when a relying service needs to verify a signed claim about exact content
bytes, its context and its lineage.

`sign_content_assertion/3` signs the exact-byte digest of content plus issuer, audience,
subject, profile, profile digest, generation, predecessor and validity window. Its result
is `{:ok, %{content_assertion: compact}}`.

The consumer computes its own digest from the bytes it has and verifies the assertion
with `BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion/2` and explicitly
trusted historical public keys and context.

Generation 1 uses an all-zero predecessor. Later assertions link to the exact prior
assertion digest; lineage and application interpretation belong to the consumer. The
profile digest identifies semantics. Treat the assertion as evidence of the content binding.

Select the suite before signing or verifying. Both signers require `:content_assertion`
on the immutable version returned by `key_snapshot/1`. The profile
`bap-action-approval/1` is produced only by `sign_action_approval/3`.

Run the [content notebook](../../tutorials/notebooks/content-assertions.livemd) for the Ed25519
content workflow. See [action approvals](../../how-to/framework-integration.md#12-sign-and-verify-an-action-approval)
for a signed content profile.

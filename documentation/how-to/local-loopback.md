# Local loopback development

Use this guide to sign requests to a development listener on the same machine.
`sign_local_loopback_report/3` selects the `ba+loopback-proof` profile with Ed25519,
a literal loopback HTTP URI, and a mandatory listener challenge. Configure the profile at
startup and use its matching verifier.

Bind only a literal loopback address and derive the canonical target from the actual
listener. Refuse startup on a routable address. The listener generates a fresh challenge,
verifies it against the proof, applies identity, policy and revocation checks, and atomically
consumes it on admission. Duplicate or unknown challenges refuse execution. Reserve the
invocation as well so a fresh challenge cannot repeat an effect.

Single-use means at most one consumption. It does not establish that the first arrival is
the legitimate sender: an interceptor can win and deny that sender. HTTP supplies neither
confidentiality nor server authentication. Use authenticated confidential transport and
appropriate local process isolation when interception is in the threat model. This profile
is a development convenience, not a production transport guarantee.

Run the [loopback notebook](../tutorials/notebooks/local-loopback.livemd) or the
[tested HTTP example](https://github.com/baselabs/bounded_authority_report_adapter/tree/master/examples/edge_agent).
The example verifies the credential and binds the holder to the configured identity
before atomically consuming the challenge. It keeps nonce state in memory. For a host that enables effects, use the
[admission order and durable storage](framework-integration.md#11-complete-host-admission-before-any-effect)
described in the integration guide.

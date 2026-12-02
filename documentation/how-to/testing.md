# Testing your integration

Use this guide to test an integration against its actual key custodian and receiving host.
A local cryptographic process exercises the behavior contract. Use the configured provider
to test its permissions, latency, rotation, deadlines and availability.

Cover the intended suite and profile, immutable identity/sign agreement, raw signature
format, malformed inputs, wrong key, wrong holder, changed request, expired windows,
unknown issuer and profile mismatch. A self-round-trip is a regression check, not
independent interoperability evidence; use the protocol's independent conformance corpus
and compare exact bytes where that contract requires them.

Test the host boundary as well: authenticate and bind identity, deny policy, revoke live,
race the same nonce and invocation, restart the store, simulate neither success nor a
commit when the real store returns uncertainty, and reconcile effects before retries.
A fresh proof for an existing invocation must not execute again.

This repository recursively executes authored Elixir samples, runs real HTTP example
tests and the notebooks, and checks source and rendered links. In the GitHub
qualification environment, run the [covering command](../../CONTRIBUTING.md#qualification).

```sh
mix ci
```

For notebook or shared-source changes it runs `elixir scripts/check_livebooks.exs --local`.
Local mode substitutes this checkout in the dependency AST. `elixir scripts/check_livebooks.exs --published`
leaves the notebooks unchanged and asserts the exact Hex version and source origin; the
publication workflow runs it right after each upload, because a commit that sets a new
version names a release Hex does not serve until it is published. Both modes compare
semantic outputs, reject an incomplete registry, and remove their temporary install cache.

# edge_agent: a runnable end-to-end reference

A minimal but real Elixir app that proves the adapter works in a deployment: an
**edge agent** signs an application report with `BoundedAuthorityReportAdapter.sign_report/3`
and POSTs it over HTTP to a **receiver** that verifies the envelope via
`BoundedAuthorityProtocol.V1.check_envelope/2`. No database, no Docker, no other
project running: the whole capability loop runs in one app.

The Livebook ([holder-request notebook](../../docs/notebooks/holder-request.livemd)) plays all three roles
in-process; THIS app adds the piece the Livebook does not: **real HTTP
transport** between an edge signer and a consumer.

## What's here

```
edge_agent/
  lib/
    edge_agent.ex               # the agent: mint → sign_report/3 → POST (Req)
    edge_agent/handle.ex        # DEMO proof-only key-handle (prod = HSM/KMS)
    edge_agent/demo_issuer.ex   # DEMO grant minter (prod = your authority service)
    edge_agent/receiver.ex      # the consumer: a Plug (Bandit) that verifies
    edge_agent/receiver/
      nonce_ledger.ex           # in-memory nonce state (an ETS table)
  config/config.exs             # shared config (agent + receiver in sync)
  test/edge_agent_test.exs      # the round-trip + the four rejection classes
  test/local_loopback_test.exs  # the loopback profile over IPv4 and IPv6
  test/plug_recipe_test.exs     # runs the library's Plug recipe as written
  test/receiver_start_test.exs  # the receiver outlives the `mix run -e` caller
```

## Run it

From `examples/edge_agent/`:

```bash
# 0. fetch deps (bounded_authority_protocol resolves from Hex)
mix deps.get

# 1. terminal one: start the receiver (listens on 127.0.0.1:4001 by default)
mix run --no-halt -e EdgeAgent.Receiver.start

# 2. terminal two: run the agent once against it
mix run -e 'EdgeAgent.run() |> IO.inspect(label: "result")'
```

You should see:

```
result: {:ok, 200, "accepted"}
```

The local-loopback profile (development listeners) has its own pair of commands. Its flow
starts when the agent GETs a single-use challenge from the listener, signs it
with `sign_local_loopback_report/3`, and POSTs. The receiver derives its expected target
from its own bound address and port, refuses to boot on a non-loopback interface, and
consumes the challenge atomically after verification and holder identity binding.
For production admission, follow the
[integration guide](../../docs/guides/framework-integration.md#11-complete-host-admission-before-any-effect).

```bash
# 1. terminal one: the loopback receiver on 127.0.0.1:4002 (the configured loopback URL)
mix run --no-halt -e 'EdgeAgent.Receiver.start(profile: :local_loopback, port: 4002)'

# 2. terminal two
mix run -e 'EdgeAgent.run_local_loopback() |> IO.inspect(label: "result")'
```

It prints the same `result: {:ok, 200, "accepted"}`. `test/local_loopback_test.exs` runs
this flow over real IPv4 and IPv6 listeners, and `test/receiver_start_test.exs` holds the
first pair of commands to working: the receiver keeps serving after the `-e` expression
returns.

`200 accepted` means the receiver decoded the raw report body, ran
`check_envelope/2` against the published demo issuer key, bound the verified
holder to the configured identity and claimed the nonce. Every step passed.

## What the receiver checks (cryptographic transport demonstration)

The receiver (`EdgeAgent.Receiver`) runs ONE `with` that fails closed to a uniform
`401 invalid`, following `docs/guides/framework-integration.md`:

1. **`V1.Json.decode(raw_body)`**: the request's RAW bytes → BAP's tagged
   `cast_arguments`. A BAP-strict decode failure (a Jason-valid-but-BAP-invalid
   body) collapses to `:invalid`.
2. **`V1.check_envelope/2`**: the grant + proof verified cryptographically
   against the published issuer key + the reconstructed expected request.
3. **Identity binding (§8)**: the verified envelope's `holder_thumbprint` must
   equal the configured identity key's thumbprint. Without this, a captured
   envelope is replayable under a different identity.
4. **Nonce dedup (§9)**: the receiver claims the nonce in ETS. Without this,
   a byte-identical request is re-accepted within `proof_max_age`.

The envelope rides as two headers (`X-BA-Grant`, `X-BA-Proof`); the raw report
body rides as the request body. Both sides decode the SAME bytes with the SAME
function, so `cast_arguments` agrees by construction.

## Run the tests

```bash
mix test
```

`test/edge_agent_test.exs` covers the happy path (via `EdgeAgent.run/1` and a
hand-built envelope) plus the four rejection classes that prove the defenses are real, not vacuous: a
tampered proof, a stranger's proof, a wrong identity (the §8 binding catches an
envelope `check_envelope` would otherwise accept), and a replayed nonce (the §9
nonce check catches a second request with the same nonce). It also rejects repeated/empty
credential headers and a mismatched method, path or query before claiming replay state.
`test/local_loopback_test.exs` runs the
loopback profile flow over real IPv4 and IPv6 listeners, and
`test/protocol_lock_parity_test.exs` keeps this app's protocol lock equal to the library's.

## Development notes (gotchas specific to this app)

This is its **own mix project** (`examples/edge_agent/mix.exs`), separate from the
library at the repo root. Its deps (req/bandit/plug) live HERE: they never touch
the library's `mix.exs`, so the library's dependency-direction wall (which
scans `lib`/`test/support`/`mix.exs`/`mix.lock`: **not `examples/`**) stays green.
See [Contributing](../../CONTRIBUTING.md) for project layout and validation commands.

- **Bandit ≥ 0.7.6:** `:ip`/`:port`/`:scheme` go at the TOP LEVEL of the Bandit
  child spec, not nested under `:options:` (nested options were removed in
  0.7.6). The old shape raises
  `Unsupported key(s) in top level config: [:options]` at server start (it passes
  `mix compile` and fails at runtime).
- **Test-file warnings surface only at `mix test` time**, not `mix compile`: this
  app has no `elixirc_paths` override, so the compile step covers `lib/` only.
  Watch the `mix test` output.
- **`V1.Json` is decode-only** (no `encode`): both the agent and the receiver
  `V1.Json.decode` the SAME raw body bytes. Don't reach for an encode; the body is
  bytes both sides decode identically.


## What this is, and is not

- **Not a production issuer.** `DemoIssuer` signs the grant with
  `BoundedAuthorityReportAdapter.sign_grant/3` and a demo issuer key handle, so the loop is
  self-contained. A real grant is minted by your authority service
  and arrives at the edge out of band.
- **Not production key custody.** `EdgeAgent.Handle` holds a `{pub, priv}` tuple in
  memory. A production edge agent implements the handle callbacks against an HSM,
  the OS keychain, or a key server: that swap is the ONE place custody enters.
- **Replay storage.** The example keeps nonce state in ETS. A
  production consumer atomically reserves nonce and `(trusted issuer, grant id, invocation
  id)` identities in shared durable storage, with retention through their acceptance windows.
- **The receiver uses the protocol package for verification.** It does not call the
  adapter; Req, Bandit and Plug provide the application's transport. That is the dependency-direction wall: the verifier consumes the public
  protocol package; the adapter is the holder-side signing glue the agent uses.

See [`docs/guides/framework-integration.md`](../../docs/guides/framework-integration.md) for the
full consumer contract a production host must implement.

## Host authorization and revocation

The HTTP receiver demonstrates signing, verification, identity binding and in-memory nonce
rejection. Its 200 response is transport acceptance only; it authorizes no business effect.
Production hosts must authenticate and bind identity, apply operation/resource policy,
consult current revocation, atomically reserve both nonce and invocation in durable shared
storage, and coordinate admission with execution and recovery. Fail closed on uncertainty.
The [framework guide](../../docs/guides/framework-integration.md) shows that handoff;
`test/plug_recipe_test.exs` executes it against real keys, a local policy and ETS store.

A single-use challenge rejects subsequent consumption. It cannot identify the legitimate
first sender: an interceptor can win the race and deny that sender. Use authenticated
confidential transport and local process isolation when interception is a threat. ETS
state is lost at restart; the demo is not a production replay or revocation store.

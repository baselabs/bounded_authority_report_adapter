# Key custody and signature suites

Use this guide to implement an Elixir key handle against your signing provider. Pass
`{module, opaque_reference}` to the adapter and keep private bytes behind the callbacks.
The callbacks run in the caller process. Bound remote calls, cancellation and retries
inside the handle.

`key_snapshot/1` returns `{:ok, {key_id, public_key, purposes, reference}}` from one
immutable key version. Resolve any moving alias during this read. Pass the returned
reference unchanged to `sign/3`. If that version is retired, refuse the request.
The adapter verifies the resulting signature against the captured public key.

## Signing purposes

| Signing path | Purpose | Signed message discriminator |
|---|---|---|
| `sign_report/3` in every module, `sign_session_proof/3` | `:holder_proof` | `dpop+jwt` |
| `sign_local_loopback_report/3` | `:loopback_proof` | `ba+loopback-proof` |
| `sign_grant/3` in every module | `:grant` | `ba+cap` |
| `sign_anchor/3` in every module | `:chain_anchor` | `ba+chain-anchor` |
| `sign_key_transition/3` in every module | `:key_transition` | `ba+key-transition` |
| `sign_content_assertion/3` in the root module and `V3` | `:content_assertion` | `ba+content-assertion` (EdDSA) or `ba+content-assertion-es256` (ES256) with another profile |
| `sign_action_approval/3` in the root module and `V3` | `:action_approval` | `ba+content-assertion` (EdDSA) or `ba+content-assertion-es256` (ES256) with profile `bap-action-approval/1` |
| `sign_offline_grant/3` | `:offline_grant` | `ba+cap-offline` |
| `sign_delegated_grant/3` | `:delegated_grant` | `ba+cap-delegated` |
| `sign_budget_window/3` | `:budget_window` | `ba+budget-window` |
| `sign_budget_assertion/3` | `:budget_assertion` | `ba+budget-assertion` |
| `sign_signed_response/3` | `:signed_response` | `ba+signed-response` |
| `sign_detached_artifact/3`, `sign_query_projection/3` | `:artifact_proof` | `ba+artifact-proof` |
| `sign_permission_answer/3` | `:permission_answer_proof` | `ba+permission-answer-proof` |
| `sign_enforcement_acknowledgment/3` | `:enforcement_acknowledgment` | `ba+enforcement-acknowledgment` |
| `sign_terminal_receipt/3` | `:federation_envelope` | No `typ`. The header has `alg` EdDSA and `b64` false, and the payload has `purpose` `federation-envelope` |
| Doctor live probe | `:diagnostic_probe` | Exact fixed message from `BoundedAuthorityReportAdapter.Custody.diagnostic_probe/0` |

Of these types, ES256 covers only `dpop+jwt`, `ba+cap`, `ba+chain-anchor`, `ba+key-transition` and
its own content type. Refuse every other type in an ES256 header.

The custodian rule applies in any language. Resolve the exact key version in the
reference, confirm that the requested purpose belongs to that version, and independently
classify the exact bytes. Sign only when classification and requested purpose agree.
Otherwise refuse before any key operation. The rule still applies when a version permits
both the requested and classified purposes.

Classify the fixed diagnostic message by exact equality. For JWS, require one period
separating two canonical unpadded base64url segments that decode to bounded JSON objects
without duplicate members. Read the protected `alg` (EdDSA or ES256) and `typ`. For a
content assertion, read the string `profile` in the payload. Refuse unknown discriminators and
malformed messages.

Refuse unencoded payloads with one exception. A terminal receipt has the protected member `b64`
with the value `false`, and its payload is JSON text, not base64url. Accept it only when the
payload is a JSON object whose `purpose` is `federation-envelope`.

In Elixir, call `BoundedAuthorityReportAdapter.Custody.purpose/1` to classify the signing
purpose. The protocol verifier checks the full wire contract.

## Signature suites

The main module uses Ed25519: 32-byte public keys and 64-byte signatures over the exact
message. `BoundedAuthorityReportAdapter.V3` uses ES256: on-curve 65-byte uncompressed
P-256 points and raw 64-byte `r || s` signatures over SHA-256. Convert a custody provider's
DER with the protocol's documented `Es256.der_to_raw/1`; never pass DER to the adapter.
Pass the exact JWS input to a provider that hashes internally. For a prehash interface,
hash the input with SHA-256 once. The adapter normalizes valid high-S returns to low-S. It does not translate between suites.

## Execute a custody handle

Run the [README signing example](../../../README.md#sign-one-request) first. This local custody process
generates real Ed25519 and P-256 keys and implements both handles. It is a development
example of the callback contract, not an HSM security claim. The handle contains only
public metadata and opaque process/key references.

```elixir
defmodule Demo.Custody do
  use GenServer

  alias BoundedAuthorityReportAdapter.Custody

  def start_link, do: GenServer.start_link(__MODULE__, %{})
  def new(pid, suite, key_id, purposes), do: GenServer.call(pid, {:new, suite, key_id, purposes})

  def snapshot(%{custody: pid, reference: reference}),
    do: GenServer.call(pid, {:snapshot, reference}, 5_000)

  def sign({pid, reference}, purpose, message),
    do: GenServer.call(pid, {:sign, reference, purpose, message}, 5_000)

  @impl true
  def init(keys), do: {:ok, keys}

  @impl true
  def handle_call({:new, suite, key_id, purposes}, _from, keys) do
    {public, private} =
      case suite do
        :ed25519 -> :crypto.generate_key(:eddsa, :ed25519)
        :p256 -> :crypto.generate_key(:ecdh, :prime256v1)
      end

    reference = make_ref()
    key = %{custody: self(), reference: reference, key_id: key_id, public: public}
    {:reply, key, Map.put(keys, reference, {suite, key_id, public, purposes, private})}
  end

  def handle_call({:snapshot, reference}, _from, keys) do
    result =
      case Map.fetch(keys, reference) do
        {:ok, {_suite, key_id, public, purposes, _private}} ->
          {:ok, {key_id, public, purposes, {self(), reference}}}

        :error ->
          {:error, :unknown_version}
      end

    {:reply, result, keys}
  end

  def handle_call({:sign, reference, purpose, message}, _from, keys) do
    result =
      with {:ok, {suite, _key_id, _public, allowed, private}} <- Map.fetch(keys, reference),
           true <- purpose in allowed,
           {:ok, ^purpose} <- Custody.purpose(message) do
        {:ok, sign_bytes(suite, message, private)}
      else
        _ -> {:error, :purpose_mismatch}
      end

    {:reply, result, keys}
  end

  defp sign_bytes(:ed25519, message, private),
    do: :crypto.sign(:eddsa, :none, message, [private, :ed25519])

  defp sign_bytes(:p256, message, private),
    do: :crypto.sign(:ecdsa, :sha256, message, [private, :prime256v1])
end

defmodule Demo.Ed25519Handle do
  @behaviour BoundedAuthorityReportAdapter

  @impl true
  defdelegate key_snapshot(handle), to: Demo.Custody, as: :snapshot

  @impl true
  def sign(purpose, message, reference), do: Demo.Custody.sign(reference, purpose, message)
end

defmodule Demo.P256Handle do
  @behaviour BoundedAuthorityReportAdapter

  @n 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

  @impl true
  defdelegate key_snapshot(handle), to: Demo.Custody, as: :snapshot

  @impl true
  def sign(purpose, message, reference) do
    with {:ok, der} <- Demo.Custody.sign(reference, purpose, message),
         {:ok, <<r::unsigned-big-256, s::unsigned-big-256>>} <-
           BoundedAuthorityProtocol.Es256.der_to_raw(der) do
      # Exercise the adapter's normalization with a valid high-S signature.
      high_s = if s > div(@n, 2), do: s, else: @n - s
      {:ok, <<r::unsigned-big-256, high_s::unsigned-big-256>>}
    end
  end
end

{:ok, custody} = Demo.Custody.start_link()
[Demo.Custody, Demo.Ed25519Handle, Demo.P256Handle]
```

Sign with the process, check the result and refuse a mismatched key:

```elixir
probe = BoundedAuthorityReportAdapter.Custody.diagnostic_probe()
key = Demo.Custody.new(custody, :ed25519, "local-holder", [:holder_proof, :diagnostic_probe])
other = Demo.Custody.new(custody, :ed25519, "other-holder", [:holder_proof])
{:ok, {_, _, _, reference}} = Demo.Ed25519Handle.key_snapshot(key)
{:ok, signature} = Demo.Ed25519Handle.sign(:diagnostic_probe, probe, reference)
true = :crypto.verify(:eddsa, :none, probe, signature, [key.public, :ed25519])
false = :crypto.verify(:eddsa, :none, probe, signature, [other.public, :ed25519])
{:error, :purpose_mismatch} = Demo.Ed25519Handle.sign(:holder_proof, probe, reference)

ec_key = Demo.Custody.new(custody, :p256, "local-ec-holder", [:diagnostic_probe])
{:ok, {_, _, _, ec_reference}} = Demo.P256Handle.key_snapshot(ec_key)
{:ok, raw} = Demo.P256Handle.sign(:diagnostic_probe, probe, ec_reference)
64 = byte_size(raw)
:ok = GenServer.stop(custody)
false = Process.alive?(custody)
```

The [ES256 custody notebook](../../tutorials/notebooks/es256-custody.livemd) exercises ES256 grant and
report signing, high-S normalization, a DER return refusal and wrong-key self-check
refusal. The [anchors and rotation notebook](../../tutorials/notebooks/anchors-and-rotation.livemd)
executes the ES256 anchor and key-transition signers.

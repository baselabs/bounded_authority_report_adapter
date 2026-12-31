defmodule BoundedAuthorityReportAdapter.TerminalReceiptSignerTest do
  use ExUnit.Case, async: true

  alias AgentBlueprintProtocol.{
    Canonicalization,
    Deployment,
    Digest,
    Error,
    Federation,
    Json,
    Signature
  }

  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.AcpFixtures, as: F
  alias BoundedAuthorityReportAdapter.AcpTestHandle, as: Handle
  alias BoundedAuthorityReportAdapter.TerminalReceiptFixtures, as: T

  setup do
    holder = start_supervised!({Handle, {[:federation_envelope], "holder", :ed25519}})
    public = F.ok!(Handle.fixture_public_key(holder))
    {unsigned, input, commitment} = T.unsigned()
    Handle.clear_calls(holder)
    %{holder: holder, public: public, unsigned: unsigned, input: input, commitment: commitment}
  end

  test "real terminal envelope verifies with exact signing input signature and commitment", c do
    entry = F.ok!(sign(c.input, c.holder)).signature
    check(Handle.calls(c.holder) == [:key_snapshot, :sign])
    message = F.ok!(Signature.signing_input(entry))
    check(Handle.message_matches?(c.holder, message))
    {:object, members} = entry
    {:string, encoded} = Map.fetch!(Map.new(members), "signature")

    check(
      Handle.signature_matches?(c.holder, message, Base.url_decode64!(encoded, padding: false))
    )

    check(verified_receipt?(entry, c.public, c.input.content_digest))
    check(match?({:ok, _}, Signature.to_compact(entry)))
    envelope = decode(c.unsigned, entry)
    facts = F.ok!(Federation.verify_commitment(envelope, context(c.public)))
    check(facts.task_identity == "task.one" and facts.terminal_state == "completed")
    check(Digest.equal?(facts.terminal_commitment, c.commitment))
    check(length(Federation.envelope_members()) == 23)
    check(map_size(Federation.member_map(envelope)) == 20)
    check(sign(c.input, c.holder, issued_at: 150) == sign(c.input, c.holder, %{issued_at: 150}))
  end

  test "real receiver refuses changed envelope key attribution pins and terminal conflict", c do
    entry = F.ok!(sign(c.input, c.holder)).signature
    envelope = decode(c.unsigned, entry)
    trusted = context(c.public)
    control = F.ok!(Federation.verify_commitment(envelope, trusted))
    {other_unsigned, other_input, _} = T.unsigned("other result")
    other_entry = F.ok!(sign(other_input, c.holder)).signature
    other = decode(other_unsigned, other_entry)
    prior = F.ok!(Federation.verify_commitment(other, trusted))
    check(control.task_identity == prior.task_identity)

    check(
      error_code(Federation.verify_commitment(decode(other_unsigned, entry), trusted)) ==
        :digest_mismatch
    )

    wrong = start_supervised!({Handle, {[:federation_envelope], "other", :ed25519}})
    wrong_public = F.ok!(Handle.fixture_public_key(wrong))

    for {changed, reason} <- [
          {%{trusted | keys: [%{key(c.public) | key_id: "other"}]}, :signature_key_unsupported},
          {%{trusted | keys: [key(wrong_public)]}, :signature_not_verified},
          {%{trusted | issuer: "issuer.other"}, :audience_mismatch},
          {%{trusted | subject: "holder.other"}, :audience_mismatch},
          {%{trusted | audience: "receiver.other"}, :audience_mismatch},
          {%{trusted | prior_receipts: [prior]}, :federation_terminal_conflict}
        ] do
      check(match?({:ok, _}, Federation.verify_commitment(envelope, trusted)))
      check(error_code(Federation.verify_commitment(envelope, changed)) == reason)
    end
  end

  test "deployment decoding refuses the terminal purpose beside a valid control", c do
    path =
      Application.app_dir(
        :agent_blueprint_protocol,
        "priv/conformance/vectors/deployment-golden.json"
      )

    bytes = File.read!(path)
    check(match?({:ok, _}, Deployment.decode(bytes)))
    value = F.ok!(Json.decode(bytes))
    {:object, members} = value
    entry = F.ok!(sign(c.input, c.holder)).signature

    changed =
      {:object, List.keystore(members, "signatures", 0, {"signatures", {:array, [entry]}})}

    changed_bytes = F.ok!(Canonicalization.encode(changed))
    check(error_code(Deployment.decode(changed_bytes)) == :invalid_constraint)
  end

  test "digest and option closure refuses before every callback", c do
    prefix = "sha-256:"
    canonical = Base.url_encode64(:crypto.hash(:sha256, "digest"), padding: false)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    <<head::binary-size(42), last>> = canonical
    {position, 1} = :binary.match(alphabet, <<last>>)
    noncanonical = head <> binary_part(alphabet, Bitwise.bor(position, 1), 1)

    bad_digests = [
      "sha256:" <> canonical,
      prefix <> canonical <> "=",
      prefix <> String.duplicate("A", 43),
      prefix <> noncanonical,
      prefix <> String.duplicate("A", 42),
      prefix <> String.duplicate("!", 43),
      1
    ]

    bad_inputs =
      Enum.map(bad_digests, &%{content_digest: &1}) ++
        [
          nil,
          [],
          :input,
          %{},
          Map.put(c.input, :extra, true),
          Map.put(c.input, :__struct__, __MODULE__),
          %{"content_digest" => c.input.content_digest}
        ]

    for bad <- bad_inputs do
      Handle.clear_calls(c.holder)
      check(sign(bad, c.holder) == {:error, :invalid_terminal_receipt})
      check(Handle.calls(c.holder) == [])
    end

    for opts <- [
          nil,
          :options,
          [issued_at: 1, issued_at: 2],
          %{issued_at: -1},
          %{issued_at: 253_402_300_800},
          %{issued_at: "now"},
          %{bounds: %{}},
          %{proof_id: "id"},
          %URI{}
        ] do
      Handle.clear_calls(c.holder)
      check(sign(c.input, c.holder, opts) == {:error, :invalid_terminal_receipt})
      check(Handle.calls(c.holder) == [])
    end
  end

  test "timestamp endpoints are accepted by the real signature verifier", c do
    for {time, text} <- [{0, "1970-01-01T00:00:00Z"}, {253_402_300_799, "9999-12-31T23:59:59Z"}] do
      entry = F.ok!(sign(c.input, c.holder, issued_at: time)).signature
      check(F.ok!(Signature.attributes(entry)).created_at == text)
      check(verified_receipt?(entry, c.public, c.input.content_digest))
    end

    check(match?({:ok, _}, sign(c.input, c.holder, %{})))
  end

  test "bad identities failed callbacks wrong key rotation and strict signature failures stay closed",
       c do
    for id <- ["", "key.with.dot", <<255>>, String.duplicate("x", 100_000)] do
      pid = start_supervised!({Handle, {[:federation_envelope], id, :ed25519}})
      check(sign(c.input, pid) == {:error, :invalid_key_handle})
      check(:sign not in Handle.calls(pid))
    end

    for mode <- [
          :short_key,
          :weak_key,
          {:raise, :key_snapshot},
          {:throw, :key_snapshot},
          {:exit, :key_snapshot}
        ] do
      Handle.mode(c.holder, mode)
      Handle.clear_calls(c.holder)
      check(sign(c.input, c.holder) == {:error, :invalid_key_handle})
      check(:sign not in Handle.calls(c.holder))
    end

    check(
      Adapter.sign_terminal_receipt(c.input, {NoSuchHandle, :ref}) ==
        {:error, :invalid_key_handle}
    )

    elliptic = start_supervised!({Handle, {[:federation_envelope], "elliptic", :p256}})
    check(sign(c.input, elliptic) == {:error, :invalid_key_handle})

    for mode <- [
          :wrong_key,
          :rotate,
          :short_signature,
          :encoded_signature,
          :list_signature,
          :noncanonical_scalar,
          :nonce_zero,
          :sign_error,
          {:raise, :sign},
          {:throw, :sign},
          {:exit, :sign}
        ] do
      pid = start_supervised!({Handle, {[:federation_envelope], "holder", :ed25519}})
      public = F.ok!(Handle.fixture_public_key(pid))

      check(
        verified_receipt?(F.ok!(sign(c.input, pid)).signature, public, c.input.content_digest)
      )

      Handle.mode(pid, mode)
      check(sign(c.input, pid) == {:error, :signing_failed})
    end
  end

  test "telemetry has no digest key id or other caller values", c do
    prefix = [:bounded_authority_report_adapter, :sign]
    id = {__MODULE__, self()}

    :ok =
      :telemetry.attach_many(
        id,
        [prefix ++ [:start], prefix ++ [:stop]],
        &__MODULE__.event/4,
        self()
      )

    on_exit(fn -> :telemetry.detach(id) end)

    for {input, class} <- [{c.input, :ok}, {%{}, :invalid_input}] do
      _ = sign(input, c.holder)
      assert_receive {:event, %{count: 1}, start}
      check(start == %{object: :terminal_receipt})
      assert_receive {:event, measurements, stop}
      check(Map.keys(measurements) == [:duration])
      check(stop == %{object: :terminal_receipt, result_class: class})
    end
  end

  def event(_, measurements, metadata, owner) do
    if self() == owner, do: send(owner, {:event, measurements, metadata})
  end

  defp verified_receipt?(entry, public, expected_digest) do
    case Signature.verify(entry, [key(public)]) do
      {:ok, %Signature.Attributes{purpose: :federation_envelope, content_digest: digest}} ->
        Digest.to_tagged(digest) == expected_digest

      _ ->
        false
    end
  end

  defp key(public), do: %Signature.PublicKey{key_id: "holder", algorithm: :ed25519, key: public}
  defp context(public), do: %Federation.Context{keys: [key(public)]}

  defp decode(unsigned, entry) do
    unsigned
    |> T.receipt_member("signature", entry)
    |> Canonicalization.encode()
    |> F.ok!()
    |> Federation.decode()
    |> F.ok!()
  end

  defp error_code({:error, %Error{code: code}}), do: code
  defp error_code(_), do: flunk("expected a closed receiver refusal")

  defp sign(input, pid, opts \\ %{issued_at: 150}) do
    Code.ensure_loaded!(Adapter)
    check(function_exported?(Adapter, :sign_terminal_receipt, 3))
    Adapter.sign_terminal_receipt(input, {Handle, pid}, opts)
  rescue
    _ -> flunk("terminal signing did not return a closed result")
  end

  defp check(true), do: :ok
  defp check(_), do: flunk("terminal receipt invariant failed")
end

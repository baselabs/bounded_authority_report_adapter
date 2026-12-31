defmodule BoundedAuthorityReportAdapter.SignSignedResponseTest do
  use ExUnit.Case, async: false

  alias BoundedAuthorityProtocol.SignedResponse.V1, as: SignedResponse
  alias BoundedAuthorityProtocol.V1.{Bounds, HistoricalPublicKey}
  alias BoundedAuthorityReportAdapter, as: Adapter

  defmodule KeyHandle do
    @moduledoc false
    @behaviour BoundedAuthorityReportAdapter

    @impl true
    def key_snapshot(pid) do
      Agent.get_and_update(pid, fn s ->
        next = %{s | snapshots: s.snapshots + 1, private: s.rotate_to || s.private}
        {{:ok, {s.kid, s.public, [:signed_response], {pid, s.public}}}, next}
      end)
    end

    @impl true
    def sign(:signed_response, message, {pid, public}) do
      Agent.get_and_update(pid, fn s ->
        # These fixtures can deliberately return a wrong-key signature to test self-verification.
        ^public = s.public
        signature = :crypto.sign(:eddsa, :none, message, [s.private, :ed25519])
        {{:ok, signature}, %{s | signs: s.signs + 1, message: message}}
      end)
    end
  end

  setup do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)

    pid =
      start_supervised!(
        {Agent,
         fn ->
           %{
             kid: "responder-key",
             public: public,
             private: private,
             rotate_to: nil,
             snapshots: 0,
             signs: 0,
             message: nil
           }
         end}
      )

    content = ~s({"status":"archived","document":"minutes-2026-10-01.pdf"})

    input = %{
      iss: "https://records.example",
      aud: "urn:example:requester:edge-7",
      iat: 150,
      status: 200,
      request_digest: :crypto.hash(:sha256, "request identity 1"),
      content: content,
      context_digest: :crypto.hash(:sha256, "host context 1"),
      provenance: ["records.example/v2", "region:us-east"]
    }

    expected = %SignedResponse.ExpectedSignedResponse{
      responder: %HistoricalPublicKey{
        key_id: "responder-key",
        public_key: public,
        valid_from: 90,
        valid_before: 210
      },
      issuer: input.iss,
      audience: input.aud,
      request_digest: input.request_digest,
      status: input.status,
      content: content,
      context_digest: input.context_digest,
      bounds: Bounds.maximum()
    }

    %{input: input, expected: expected, pid: pid, handle: {KeyHandle, pid}}
  end

  test "typed signer returns a compact accepted by the protocol package's verifier", c do
    assert {:ok, %{signed_response: compact}} =
             Adapter.sign_signed_response(c.input, c.handle, %{})

    assert {:ok, facts} = SignedResponse.verify_response(compact, c.expected)
    assert facts.verification == :signature_and_binding
    assert facts.trust == :not_evaluated
    assert facts.status == 200
    assert facts.provenance == c.input.provenance
    assert {:ok, facts.body_digest} == SignedResponse.body_digest(c.input.content, %{})
    assert Agent.get(c.pid, &{&1.snapshots, &1.signs}) == {1, 1}

    response =
      struct!(SignedResponse.SignedResponse, Map.put(c.input, :responder_key_id, "responder-key"))

    assert {:ok, signing} = SignedResponse.response_signing_input(response, %{})
    assert Agent.get(c.pid, & &1.message) == signing.message
  end

  test "an empty body signs and verifies; the body digest is computed by the protocol package",
       c do
    input = %{c.input | content: ""}
    assert {:ok, %{signed_response: compact}} = Adapter.sign_signed_response(input, c.handle)
    assert {:ok, facts} = SignedResponse.verify_response(compact, %{c.expected | content: ""})
    assert {:ok, facts.body_digest} == SignedResponse.body_digest("", %{})
    assert {:error, :invalid} = SignedResponse.verify_response(compact, c.expected)
  end

  test "signer owns the key id; input and opts cannot substitute identity or fixed version", c do
    input =
      Map.merge(c.input, %{
        responder_key_id: "forged",
        kid: "forged",
        public_key: <<0::256>>,
        body_digest: <<1::256>>,
        v: 9
      })

    assert {:ok, %{signed_response: compact}} = Adapter.sign_signed_response(input, c.handle)

    for opts <- [%{responder_key_id: "forged"}, [role_attestation: :irrelevant]] do
      assert {:error, :invalid_signed_response} =
               Adapter.sign_signed_response(input, c.handle, opts)
    end

    assert {:ok, decoded} = SignedResponse.decode_response(compact, %{})
    assert decoded.responder_key_id == "responder-key"
    assert decoded.version == 1
    assert {:ok, decoded.body_digest} == SignedResponse.body_digest(c.input.content, %{})
    assert {:ok, _} = SignedResponse.verify_response(compact, c.expected)
  end

  test "a real alternate signing key is rejected by the shared wrong-key guard", c do
    {_public, private} = :crypto.generate_key(:eddsa, :ed25519)
    Agent.update(c.pid, &%{&1 | private: private})
    assert {:error, :signing_failed} = Adapter.sign_signed_response(c.input, c.handle, %{})
  end

  test "a real post-snapshot key rotation is rejected before compact return", c do
    {_public, private} = :crypto.generate_key(:eddsa, :ed25519)
    Agent.update(c.pid, &%{&1 | rotate_to: private})
    assert {:error, :signing_failed} = Adapter.sign_signed_response(c.input, c.handle, %{})
    assert Agent.get(c.pid, &{&1.snapshots, &1.signs}) == {1, 1}
  end

  test "each required member must be present with its basic shape", c do
    for {key, value} <- c.input do
      assert {:error, :invalid_signed_response} =
               Adapter.sign_signed_response(Map.delete(c.input, key), c.handle, %{})

      invalid =
        cond do
          is_binary(value) -> 123
          is_integer(value) -> "123"
          is_list(value) -> "not a list"
        end

      assert {:error, :invalid_signed_response} =
               Adapter.sign_signed_response(Map.put(c.input, key, invalid), c.handle, %{})
    end

    # Provenance must be a proper list of strings.
    for provenance <- [[:atom], ["ok" | "improper"], [123], ["ok", nil]] do
      assert {:error, :invalid_signed_response} =
               Adapter.sign_signed_response(%{c.input | provenance: provenance}, c.handle, %{})
    end

    assert {:error, :invalid_signed_response} =
             Adapter.sign_signed_response(:invalid, c.handle, %{})

    assert Agent.get(c.pid, & &1.signs) == 0
  end

  test "the protocol package rejects digest, status, provenance and bounds semantics before signing",
       c do
    for change <- [
          %{request_digest: <<0::256>>},
          %{context_digest: <<0::256>>},
          %{request_digest: <<1>>},
          %{context_digest: <<1::248>>},
          %{status: 199},
          %{status: 600},
          %{provenance: ["bad token!"]},
          %{provenance: ["dup", "dup"]},
          %{provenance: Enum.map(1..9, &"token-#{&1}")},
          %{provenance: [""]},
          %{aud: ""},
          %{iss: ""}
        ] do
      assert {:error, {:producer_error, :invalid}} =
               Adapter.sign_signed_response(Map.merge(c.input, change), c.handle, %{}),
             "expected the producer to refuse #{inspect(change)}"
    end

    assert {:error, {:producer_error, :invalid}} =
             Adapter.sign_signed_response(c.input, c.handle, %{bounds: %{compact_bytes: 1}})

    assert {:error, {:producer_error, :invalid}} =
             Adapter.sign_signed_response(c.input, c.handle, %{bounds: %{response_body_bytes: 3}})

    assert Agent.get(c.pid, & &1.signs) == 0
  end

  test "the content bound applies to the body hashed by the producer", c do
    size = byte_size(c.input.content)

    assert {:ok, _} =
             Adapter.sign_signed_response(c.input, c.handle, %{
               bounds: %{response_body_bytes: size}
             })

    assert {:error, {:producer_error, :invalid}} =
             Adapter.sign_signed_response(c.input, c.handle,
               bounds: %{response_body_bytes: size - 1}
             )
  end

  test "invalid handles and malformed options fail closed without signing", c do
    assert {:error, :invalid_key_handle} = Adapter.sign_signed_response(c.input, :invalid, %{})

    for opts <- [:defaults, nil, %URI{}, [:bounds], [bounds: %{}, bounds: %{}]] do
      assert {:error, :invalid_signed_response} =
               Adapter.sign_signed_response(c.input, c.handle, opts)
    end

    assert Agent.get(c.pid, & &1.signs) == 0

    assert {:error, {:producer_error, :invalid}} =
             Adapter.sign_signed_response(c.input, c.handle, bounds: %{compact_bytes: 1})
  end

  test "a changed byte of the signature, the body or the bindings is rejected by the verifier",
       c do
    assert {:ok, %{signed_response: compact}} =
             Adapter.sign_signed_response(c.input, c.handle, %{})

    [h, p, sig] = String.split(compact, ".")
    <<first, rest::binary>> = Base.url_decode64!(sig, padding: false)

    tampered =
      Enum.join(
        [h, p, Base.url_encode64(<<Bitwise.bxor(first, 1), rest::binary>>, padding: false)],
        "."
      )

    assert {:error, :invalid} = SignedResponse.verify_response(tampered, c.expected)

    assert {:error, :invalid} =
             SignedResponse.verify_response(compact, %{
               c.expected
               | content: c.input.content <> " "
             })

    assert {:error, :invalid} =
             SignedResponse.verify_response(compact, %{c.expected | status: 201})

    assert {:error, :invalid} =
             SignedResponse.verify_response(compact, %{
               c.expected
               | request_digest: :crypto.hash(:sha256, "request identity 2")
             })

    assert {:error, :invalid} =
             SignedResponse.verify_response(compact, %{
               c.expected
               | audience: "urn:example:requester:edge-8"
             })
  end

  test "telemetry emits only closed object and result axes", c do
    id = {__MODULE__, make_ref()}
    events = for phase <- [:start, :stop], do: [:bounded_authority_report_adapter, :sign, phase]
    :ok = :telemetry.attach_many(id, events, &__MODULE__.capture/4, self())
    on_exit(fn -> :telemetry.detach(id) end)

    assert {:error, :invalid_signed_response} = Adapter.sign_signed_response(%{}, c.handle, %{})

    assert_receive {:event, [:bounded_authority_report_adapter, :sign, :start], %{count: 1},
                    %{object: :signed_response} = metadata}

    assert map_size(metadata) == 1

    assert_receive {:event, [:bounded_authority_report_adapter, :sign, :stop],
                    %{duration: duration},
                    %{object: :signed_response, result_class: :invalid_input} = metadata}

    assert map_size(metadata) == 2
    assert is_integer(duration) and duration >= 0
  end

  def capture(event, measurements, metadata, pid),
    do: send(pid, {:event, event, measurements, metadata})
end

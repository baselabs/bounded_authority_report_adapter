defmodule BoundedAuthorityReportAdapter.ConformanceRoundtripTest do
  @moduledoc """
  The conformance round-trip suite. Makes BAP's published
  `grant-holder-proof.json` vector the oracle for the adapter's envelope
  contract. Bars:

    * **(i)** published ENVELOPE cases verify via `check_envelope/2` matching
      each declared `expected_verdict`.
    * **(i-grant)** published GRANT-TIME cases (`grant_time_cases`, grant-only,
      no proof) verify via `verify_grant/3` matching each declared verdict.
    * **(iii)** adapter-coherent round-trip: the adapter signs a fresh holder
      proof against a fresh issuer-signed grant binding that holder; the
      envelope verifies green.
    * **(iv)** defect-injection non-vacuity: a bad-signature or tampered-body
      envelope goes RED (proven RED-first).

  ## What is not covered

  An adapter-produced proof cannot verify against the *published* grant: the verifier binds
  the proof's holder thumbprint to the grant's `cnf.jkt`, and the published
  holder's private key is not tracked. Bar (iii) re-issues a grant against the adapter's fresh holder.
  """

  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.V1
  alias BoundedAuthorityProtocol.V1.{Credentials, TrustedIssuer}
  alias BoundedAuthorityReportAdapter.Conformance.VectorCase
  alias BoundedAuthorityReportAdapter.Keys.RawKey
  alias BoundedAuthorityReportAdapter.TestKeys

  # Pinned evaluation time for the adapter-coherent bar (iii): aligned to the
  # fixture grant windows (the TestKeys grant builder is the issuer here).
  @now 1_750_000_000

  # The cast_arguments for bar (iii): tagged Json.value() form (a
  # raw map is rejected by RequestDigest.typed/1).
  @cast_arguments {:object, [{"record", {:object, [{"region", {:string, "us-east"}}]}}]}
  @operation "report_external_materialization"

  describe "bar (i): published ENVELOPE cases verify via check_envelope/2" do
    # Each envelope test reads its case's declared `expected_verdict` and asserts
    # check_envelope matches it, so a verdict drift in the vector reds the test.
    defp assert_envelope_verdict(grant, proof, expected_request, declared_verdict) do
      result = V1.check_envelope(%Credentials{grant: grant, proof: proof}, expected_request)

      case declared_verdict do
        "valid" ->
          assert {:ok, _facts} = result,
                 "case declared valid but check_envelope returned #{inspect(result)}"

        "invalid" ->
          assert {:error, :invalid} = result,
                 "case declared invalid but check_envelope returned #{inspect(result)}"
      end
    end

    @tag :conformance
    test "top-level grant+proof verify per the declared verdict (valid)" do
      v = VectorCase.vector()
      verdict = v["expected"]["verdict"]

      assert_envelope_verdict(
        v["grant"]["compact"],
        v["proof"]["compact"],
        VectorCase.expected_request(:top_level),
        verdict
      )
    end

    @tag :conformance
    test "received_member_order_variant grant+proof verify per the declared verdict (valid)" do
      # A SEPARATE issuer-signed grant+proof pair (its ath is distinct from the
      # top-level). It is verified with its own grant + its own
      # expected_request (derived from the shared expected_context).
      rmo = VectorCase.vector()["received_member_order_variant"]

      assert_envelope_verdict(
        rmo["grant"]["compact"],
        rmo["proof"]["compact"],
        VectorCase.expected_request(rmo),
        rmo["expected_verdict"]
      )
    end

    @tag :conformance
    test "positive_cases.nonce_absent verifies per the declared verdict (valid), with per-case :not_required nonce" do
      # The proof payload carries NO nonce. The shared expected_context.nonce
      # would red this declared-valid case; the per-case derivation in
      # VectorCase sets nonce: :not_required.
      v = VectorCase.vector()
      na = v["positive_cases"]["nonce_absent"]

      assert_envelope_verdict(
        v["grant"]["compact"],
        na["proof"]["compact"],
        VectorCase.expected_request(na),
        na["expected_verdict"]
      )
    end

    @tag :conformance
    test "negative_cases.wrong_holder verifies per the declared verdict (invalid)" do
      v = VectorCase.vector()
      wh = v["negative_cases"]["wrong_holder"]

      assert_envelope_verdict(
        v["grant"]["compact"],
        wh["proof"]["compact"],
        VectorCase.expected_request(wh),
        wh["expected_verdict"]
      )
    end

    @tag :conformance
    test "negative_cases.duplicate_member goes red (invalid)" do
      # The duplicate_member case compact is multiply-defective by construction
      # (its protected header carries a duplicated "alg" member, AND its payload
      # is `{"v":1}` missing every required proof member, AND its embedded
      # thumbprint differs from the grant's cnf.jkt). check_envelope returns an
      # opaque {:error, :invalid}, so the first assert proves the envelope REDS
      # but CANNOT attribute the red to the duplicate-member rejection
      # specifically: a verifier that tolerated duplicate members would still
      # red here on the other defects.
      #
      # The second assert (decoding the protected header through BAP's normative
      # Json.decode) is an INDEPENDENT property: it proves BAP's JSON decoder
      # rejects objects with duplicated member keys, applied to the case's
      # `{"alg":"EdDSA","alg":"HS256","typ":"ba+cap"}` header. This is a
      # decoder property, not an envelope-verifier attribution: the two
      # asserts together show (a) the published case reds and (b) BAP's decoder
      # rejects duplicate members, but not that (a) is caused by (b).
      v = VectorCase.vector()
      dm = v["negative_cases"]["duplicate_member"]

      assert_envelope_verdict(
        v["grant"]["compact"],
        dm["compact"],
        VectorCase.expected_request(:top_level),
        dm["expected_verdict"]
      )

      # BAP's normative Json.decode rejects an object with a duplicated member
      # key: an independent decoder property, verified on the case's header.
      protected_segment = dm["protected_segment"]

      assert {:error, :invalid} =
               V1.Json.decode(
                 Base.url_decode64!(protected_segment, padding: false),
                 V1.Bounds.maximum()
               )
    end

    @tag :conformance
    test "negative_cases.selector_denied.equals verifies per the declared verdict (invalid selector)" do
      v = VectorCase.vector()
      sd = v["negative_cases"]["selector_denied"]["equals"]

      assert_envelope_verdict(
        v["grant"]["compact"],
        sd["proof"]["compact"],
        VectorCase.expected_request(sd),
        sd["expected_verdict"]
      )
    end

    @tag :conformance
    test "negative_cases.selector_denied.one_of verifies per the declared verdict (invalid selector)" do
      v = VectorCase.vector()
      sd = v["negative_cases"]["selector_denied"]["one_of"]

      assert_envelope_verdict(
        v["grant"]["compact"],
        sd["proof"]["compact"],
        VectorCase.expected_request(sd),
        sd["expected_verdict"]
      )
    end

    @tag :conformance
    test "every nonce-carrying published case's nonce VALUE equals expected_context.nonce (no silent drift)" do
      # The proof payload is the only per-case signal for whether a nonce is expected. Its
      # value comes from expected_context.nonce["required"]. A vector edit that moves one
      # case's nonce away from expected_context fails here, as well as in
      # the per-case verify.
      v = VectorCase.vector()
      authoritative = v["expected_context"]["nonce"]["required"]

      carrying =
        [v["proof"], v["received_member_order_variant"]["proof"]]
        |> Kernel.++(Enum.map(Map.values(v["negative_cases"]["selector_denied"]), & &1["proof"]))
        |> Kernel.++([v["negative_cases"]["wrong_holder"]["proof"]])

      for proof <- carrying do
        payload_nonce = proof["payload"]["nonce"]

        assert payload_nonce == authoritative,
               "a published nonce-carrying proof's nonce drifted from expected_context.nonce: #{inspect(payload_nonce)} != #{inspect(authoritative)}"
      end
    end

    @tag :conformance
    test "the harness covers EVERY published positive/negative case + nested sub-cases (no silent gap)" do
      # Exhaustive-coverage guard: the bar (i) tests
      # access cases through fixed literal keys, so a case ADDED to the vector's
      # positive_cases/negative_cases would reach no test and the suite stays
      # green. This test asserts the published case-set keys EXACTLY match the
      # set the per-case tests cover: so a new case reds here until a covering
      # test is added, and a dropped case reds if a test references a removed key.
      # It ALSO enumerates nested sub-cases (e.g. selector_denied.equals/one_of)
      # so a sub-case added under an existing container key can't slip through.
      v = VectorCase.vector()

      positive = Map.keys(v["positive_cases"]) |> MapSet.new()
      negative = Map.keys(v["negative_cases"]) |> MapSet.new()
      published = MapSet.union(positive, negative)

      covered =
        MapSet.new([
          "nonce_absent",
          "wrong_holder",
          "duplicate_member",
          "selector_denied"
        ])

      assert published == covered,
             "published case set (#{inspect(MapSet.to_list(published))}) != covered set (#{inspect(MapSet.to_list(covered))}). A case was added or removed without a matching test."

      # Nested sub-cases under selector_denied (a container whose value is a map
      # of sub-cases). Each sub-case must be covered by a per-case test that
      # references its key.
      selector_subcases =
        case v["negative_cases"]["selector_denied"] do
          sub when is_map(sub) ->
            Enum.flat_map(sub, fn
              {key, %{"proof" => _}} -> [key]
              _ -> []
            end)

          _ ->
            []
        end
        |> MapSet.new()

      covered_subcases = MapSet.new(["equals", "one_of"])

      assert selector_subcases == covered_subcases,
             "selector_denied sub-cases (#{inspect(MapSet.to_list(selector_subcases))}) != covered (#{inspect(MapSet.to_list(covered_subcases))}). A sub-case was added or removed without a matching test."
    end
  end

  describe "bar (i-grant): published GRANT-TIME cases verify via verify_grant/3" do
    # The grant_time_cases carry ONLY a grant (no proof). They are
    # grant-time-predicate exercises; the published proof's ath binds the
    # top-level grant, so check_envelope reds at the ath binding before the
    # time predicate is reached. The grant-only verifier verify_grant/3 is the
    # correct surface.

    @tag :conformance
    test "every grant_time_case matches its declared expected_verdict via verify_grant/3" do
      v = VectorCase.vector()
      trusted = VectorCase.trusted_issuer()
      expected_grant = VectorCase.expected_grant()

      for gtc <- v["grant_time_cases"] do
        verdict = gtc["expected_verdict"]

        result =
          V1.verify_grant(gtc["grant"]["compact"], trusted, expected_grant)

        case verdict do
          "valid" ->
            assert {:ok, _facts} = result,
                   "grant_time_case #{gtc["name"]} declared valid but verify_grant red"

          "invalid" ->
            assert {:error, :invalid} = result,
                   "grant_time_case #{gtc["name"]} declared invalid but verify_grant green"
        end
      end
    end

    @tag :conformance
    test "the grant_time_cases pin is non-vacuous: at least one valid AND one invalid" do
      cases = VectorCase.vector()["grant_time_cases"]
      verdicts = Enum.map(cases, & &1["expected_verdict"]) |> MapSet.new()

      assert MapSet.member?(verdicts, "valid"),
             "no valid grant_time_cases. The pin would be vacuously red-only"

      assert MapSet.member?(verdicts, "invalid"),
             "no invalid grant_time_cases. The pin would be vacuously green-only"
    end
  end

  describe "bar (iii): adapter-coherent round-trip (fresh holder + fresh grant)" do
    # The reachable form of "adapter-produced proof verifies": the adapter signs
    # a proof with a fresh holder keypair against a freshly issuer-signed grant
    # binding that holder's thumbprint. The published
    # grant's cnf.jkt binds the published holder, whose private key is not tracked, so
    # no fresh-holder proof can verify against it. This bar proves the adapter's proof is byte-compatible with a grant a
    # real issuer would mint for that holder.

    @tag :conformance
    test "an envelope signed through the adapter verifies green via check_envelope/2" do
      {holder_pub, _holder_priv} = TestKeys.holder_keypair()
      thumb = TestKeys.holder_thumbprint_raw(holder_pub)

      {grant_compact, issuer_pub} =
        TestKeys.issuer_signed_grant_compact(thumb,
          issued_at: @now - 100,
          not_before: @now - 100,
          expires_at: @now + 3600
        )

      report = %{
        grant_compact: grant_compact,
        operation: @operation,
        method: "POST",
        target_uri: "https://api.example.test/invoke",
        invocation_id: "123e4567-e89b-42d3-a456-426614174000",
        cast_arguments: @cast_arguments,
        nonce: nil
      }

      assert {:ok, %{grant: grant, proof: proof}} =
               BoundedAuthorityReportAdapter.sign_report(
                 report,
                 {RawKey, TestKeys.holder_keypair()},
                 %{issued_at: @now - 50, proof_id: "adapter-coherent-001"}
               )

      # The grant passes through; the adapter signs ONLY the proof.
      assert grant == grant_compact

      assert {:ok, _facts} =
               V1.check_envelope(
                 %Credentials{grant: grant, proof: proof},
                 %V1.ExpectedRequest{
                   trusted_issuer: %TrustedIssuer{
                     key_id: "issuer-2026-07",
                     public_key: issuer_pub
                   },
                   issuer: "https://issuer.example.test",
                   audience: "https://verifier.example.test",
                   method: report.method,
                   target_uri: report.target_uri,
                   invocation_id: report.invocation_id,
                   operation: report.operation,
                   cast_arguments: report.cast_arguments,
                   evaluation_time: @now,
                   clock_skew: 60,
                   proof_max_age: 300,
                   # The proof carries no nonce (report.nonce == nil); the
                   # shared {:required, _} would red at nonce_matches?/2.
                   nonce: :not_required,
                   bounds: V1.Bounds.maximum()
                 }
               )
    end
  end

  describe "bar (iv): defect-injection non-vacuity (RED-first)" do
    # The protected mutation: a tampered proof must go RED. A suite of green
    # paths passes over a broken contract; the
    # defect-injection tests prove the harness is not vacuously green. Each
    # injected defect is proven RED; the un-tampered envelope is green.

    setup do
      # Build the green envelope once (bar iii's mechanism).
      {holder_pub, _holder_priv} = TestKeys.holder_keypair()
      thumb = TestKeys.holder_thumbprint_raw(holder_pub)

      {grant_compact, issuer_pub} =
        TestKeys.issuer_signed_grant_compact(thumb,
          issued_at: @now - 100,
          not_before: @now - 100,
          expires_at: @now + 3600
        )

      report = %{
        grant_compact: grant_compact,
        operation: @operation,
        method: "POST",
        target_uri: "https://api.example.test/invoke",
        invocation_id: "123e4567-e89b-42d3-a456-426614174000",
        cast_arguments: @cast_arguments,
        nonce: nil
      }

      {:ok, %{grant: grant, proof: proof}} =
        BoundedAuthorityReportAdapter.sign_report(
          report,
          {RawKey, TestKeys.holder_keypair()},
          %{issued_at: @now - 50, proof_id: "defect-injection-001"}
        )

      expected =
        %V1.ExpectedRequest{
          trusted_issuer: %TrustedIssuer{key_id: "issuer-2026-07", public_key: issuer_pub},
          issuer: "https://issuer.example.test",
          audience: "https://verifier.example.test",
          method: report.method,
          target_uri: report.target_uri,
          invocation_id: report.invocation_id,
          operation: report.operation,
          cast_arguments: report.cast_arguments,
          evaluation_time: @now,
          clock_skew: 60,
          proof_max_age: 300,
          nonce: :not_required,
          bounds: V1.Bounds.maximum()
        }

      # The un-tampered envelope MUST be green: otherwise the red tests below
      # prove nothing (they would red for the wrong reason).
      assert {:ok, _} = V1.check_envelope(%Credentials{grant: grant, proof: proof}, expected)

      %{grant: grant, proof: proof, expected: expected}
    end

    @tag :conformance
    test "the un-tampered envelope is green (the non-vacuity baseline)", %{
      grant: grant,
      proof: proof,
      expected: expected
    } do
      assert {:ok, _} = V1.check_envelope(%Credentials{grant: grant, proof: proof}, expected)
    end

    @tag :conformance
    test "a flipped proof-signature byte goes RED", %{
      grant: grant,
      proof: proof,
      expected: expected
    } do
      tampered = flip_signature_byte(proof)

      assert {:error, :invalid} =
               V1.check_envelope(%Credentials{grant: grant, proof: tampered}, expected)
    end

    @tag :conformance
    test "a malformed proof signature goes RED", %{
      grant: grant,
      proof: proof,
      expected: expected
    } do
      [protected, payload, _signature] = String.split(proof, ".")
      malformed = Enum.join([protected, payload, "!not-base64url!"], ".")

      assert {:error, :invalid} =
               V1.check_envelope(%Credentials{grant: grant, proof: malformed}, expected)
    end

    @tag :conformance
    test "a tampered ba_req payload byte goes RED at the request-hash field binding",
         %{
           grant: grant,
           proof: proof,
           expected: expected
         } do
      # Flip a byte inside the ba_req value. The verifier compares the request digest before it
      # checks the signature, so this case fails at the field binding, unlike the
      # signature-flip test.
      tampered = flip_ba_req_value_byte(proof)

      assert {:error, :invalid} =
               V1.check_envelope(%Credentials{grant: grant, proof: tampered}, expected)
    end

    @tag :conformance
    test "the published vector's tamper_verdicts all go RED through check_envelope (the oracle + the verifier agree)" do
      # The published expected.tamper_verdicts declares 7 tamper classes. Each tampered
      # credential is constructed here and must be rejected by check_envelope.
      v = VectorCase.vector()
      grant = v["grant"]["compact"]
      proof = v["proof"]["compact"]
      expected = VectorCase.expected_request(:top_level)

      # The 6 byte-flip tamper classes: flip a byte in the named segment of the
      # named compact. Each must red through check_envelope.
      flips = %{
        "grant_protected_byte_flip" => {:grant, 0},
        "grant_payload_byte_flip" => {:grant, 1},
        "grant_signature_byte_flip" => {:grant, 2},
        "proof_protected_byte_flip" => {:proof, 0},
        "proof_payload_byte_flip" => {:proof, 1},
        "proof_signature_byte_flip" => {:proof, 2}
      }

      for {tamper_class, verdict} <- v["expected"]["tamper_verdicts"] do
        assert verdict == "invalid",
               "published tamper_verdict #{tamper_class} is #{verdict}, expected invalid"

        case Map.fetch(flips, tamper_class) do
          {:ok, {which, segment}} ->
            tampered =
              case which do
                :grant -> %Credentials{grant: flip_segment_byte(grant, segment), proof: proof}
                :proof -> %Credentials{grant: grant, proof: flip_segment_byte(proof, segment)}
              end

            assert {:error, :invalid} = V1.check_envelope(tampered, expected),
                   "tamper #{tamper_class} did not go RED through check_envelope"

          :error when tamper_class == "request_operation_drift" ->
            # The verifier must not let a caller reinterpret the signed request
            # as a broader operation than the proof binds.
            drifted = %{expected | operation: "write_record"}

            assert {:error, :invalid} =
                     V1.check_envelope(%Credentials{grant: grant, proof: proof}, drifted),
                   "tamper request_operation_drift did not go RED through check_envelope"

          :error ->
            flunk("unhandled published tamper class: #{tamper_class}")
        end
      end
    end
  end

  # --- defect-injection helpers ---

  defp flip_signature_byte(compact) do
    # compact = protected.payload.signature. Flip the LAST byte of the signature
    # segment (byte 63 of the 64-byte Ed25519 signature: the high byte of the
    # second half, S). A single-bit change invalidates the signature; the red
    # comes from verify_signature/3 in verify_proof_parsed (the signature no
    # longer verifies against the holder public key), proving signature binding.
    [protected, payload, signature_b64] = String.split(compact, ".")
    signature = Base.url_decode64!(signature_b64, padding: false)
    {pre, <<last>> = _rest} = split_last(signature)
    flipped = <<pre::binary, Bitwise.bxor(last, 0x01)>>

    protected <> "." <> payload <> "." <> Base.url_encode64(flipped, padding: false)
  end

  # Flip a byte in segment `segment_index` (0=protected, 1=payload, 2=signature)
  # of a compact JWS. Used by the published-tamper test to exercise every one of
  # the vector's 6 byte-flip tamper classes through check_envelope. For JSON
  # segments (protected=0, payload=1), flips an interior NON-STRUCTURAL byte
  # (walking backward from the end past `}`/structural bytes) so the re-encoded
  # segment stays VALID JSON with a CHANGED value: forcing the red through a
  # signed-field binding or signature check, NOT a malformed-JSON parse reject. For the signature segment (2), flips the last byte (a signature
  # byte, not JSON).
  defp flip_segment_byte(compact, segment_index) do
    segments = String.split(compact, ".")
    {seg_b64, rest} = List.pop_at(segments, segment_index)
    decoded = Base.url_decode64!(seg_b64, padding: false)
    flipped = flip_segment_value_byte(decoded, segment_index)

    List.insert_at(rest, segment_index, Base.url_encode64(flipped, padding: false))
    |> Enum.join(".")
  end

  defp flip_segment_value_byte(decoded, 2 = _signature_segment) do
    {pre, <<last>> = _rest} = split_last(decoded)
    <<pre::binary, Bitwise.bxor(last, 0x01)>>
  end

  defp flip_segment_value_byte(decoded, _json_segment) do
    # Walk backward from the end to the first byte whose value AND its flip are
    # both non-structural (so the flipped JSON stays valid). Structural bytes:
    # " : , { } [ ] and whitespace.
    bytes = :binary.bin_to_list(decoded)
    structural = MapSet.new([?", ?:, ?,, ?{, ?}, ?[, ?], ?\s, ?\t, ?\n, ?\r])

    idx =
      bytes
      |> Enum.reverse()
      |> Enum.with_index()
      |> Enum.find_value(fn {byte, rev_idx} ->
        abs_idx = length(bytes) - 1 - rev_idx
        flipped = Bitwise.bxor(byte, 0x01)

        if not MapSet.member?(structural, byte) and
             not MapSet.member?(structural, flipped),
           do: abs_idx
      end) || raise "no non-structural byte found in segment"

    {pre, [target | tail]} = Enum.split(bytes, idx)
    IO.iodata_to_binary(pre ++ [Bitwise.bxor(target, 0x01)] ++ tail)
  end

  # Flip the first byte inside the ba_req string VALUE of the proof payload.
  # The verifier compares the request digest before it checks the signature, so the tampered
  # ba_req fails at the field binding.
  defp flip_ba_req_value_byte(compact) do
    [protected, payload_b64, signature_b64] = String.split(compact, ".")
    payload = Base.url_decode64!(payload_b64, padding: false)
    bytes = :binary.bin_to_list(payload)
    key = ~c'"ba_req"'
    {key_end, _} = find_subsequence(bytes, key) || raise "no ba_req key in payload"
    rest = Enum.drop(bytes, key_end)
    {:ok, colon_idx} = find_next_nonstructural(rest, 0)
    {:ok, open_quote_idx} = find_next_nonstructural(rest, colon_idx + 1)
    value_byte_abs = key_end + open_quote_idx + 1
    {head, [target | tail]} = Enum.split(bytes, value_byte_abs)
    flipped = IO.iodata_to_binary(head ++ [Bitwise.bxor(target, 0x01)] ++ tail)

    protected <>
      "." <>
      Base.url_encode64(flipped, padding: false) <>
      "." <> signature_b64
  end

  # First index in `list` (from `start`) whose byte is not a JSON whitespace byte.
  defp find_next_nonstructural(list, start) do
    ws = MapSet.new([?\s, ?\t, ?\n, ?\r])

    list
    |> Enum.drop(start)
    |> Enum.with_index(start)
    |> Enum.find_value(fn {b, i} -> if not MapSet.member?(ws, b), do: i end)
    |> case do
      nil -> :error
      i -> {:ok, i}
    end
  end

  # First index in `list` where the subsequence `sub` begins; returns
  # {index_after_match, true} or nil.
  defp find_subsequence(list, sub) do
    sub_len = length(sub)
    n = length(list)

    0..max(0, n - sub_len)
    |> Enum.find_value(fn i ->
      if Enum.slice(list, i, sub_len) == sub, do: {i + sub_len, true}
    end)
  end

  # Splits a binary into {all-but-last-byte, last-byte} via a list (avoids the
  # compiler's "accessed inside size() but defined outside of the match"
  # warning that fires when a variable is used in a size expression derived
  # from that same variable).
  defp split_last(<<last>>) when is_integer(last), do: {<<>>, <<last>>}

  defp split_last(binary) do
    bytes = :binary.bin_to_list(binary)
    {pre_bytes, [last]} = Enum.split(bytes, -1)
    {IO.iodata_to_binary(pre_bytes), <<last>>}
  end
end

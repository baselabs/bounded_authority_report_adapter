defmodule Mix.Tasks.BoundedAuthorityReportAdapter.Doctor do
  @shortdoc "Preflight-checks a key-handle module against the adapter's contract"

  @moduledoc """
  Preflight-checks the required custody callbacks and one immutable key snapshot.

      mix bounded_authority_report_adapter.doctor --handle MyApp.HolderKey [--ref term] [--live] [--major 1|3]

  The doctor checks the public key, derives its RFC 7638 thumbprint and validates the
  snapshot's closed purpose list. Pass `--major 1` for Ed25519, or
  `--major 3` for P-256. A missing callback, invalid snapshot or failed live probe exits
  nonzero.

  With `--live` and `:diagnostic_probe` in the snapshot, the doctor verifies a signature
  over its fixed probe. It then offers the same bytes under a real signing purpose and
  checks that custody refuses them. A P-256 signature with high S produces an advisory.
  A handle without `:diagnostic_probe` receives no signing calls.

  `--ref` is an Elixir term evaluated in the doctor's VM.
  """

  use Mix.Task

  alias BoundedAuthorityReportAdapter, as: Adapter
  alias BoundedAuthorityReportAdapter.Custody

  @required_callbacks [key_snapshot: 1, sign: 3]
  @valid_majors [1, 3]

  @impl Mix.Task
  def run(args) do
    {opts, _parsed, invalid} =
      OptionParser.parse(args,
        strict: [handle: :string, ref: :string, live: :boolean, major: :integer]
      )

    with :ok <- reject_invalid_options(invalid),
         {:ok, module} <- fetch_module(opts),
         {:ok, major} <- fetch_major(opts),
         ref <- fetch_ref(opts) do
      {report, key_info} = inspect_handle(module, ref, Keyword.get(opts, :live, false), major)
      report_and_exit(report, key_info)
    else
      {:error, line} ->
        Mix.shell().error("[FATAL] #{line}")
        exit({:shutdown, 1})
    end
  end

  defp report_and_exit(report, key_info) do
    for line <- report.fatals, do: Mix.shell().error("[FATAL] #{line}")
    for line <- report.advisories, do: Mix.shell().info("[advisory] #{line}")
    if key_info, do: Mix.shell().info("[info] #{key_info}")
    verdict(report)
  end

  defp verdict(%{fatals: [_ | _] = fatals}) do
    Mix.shell().error("doctor: #{length(fatals)} fatal finding(s): fix before wiring")
    exit({:shutdown, 1})
  end

  defp verdict(%{advisories: [_ | _] = advisories}),
    do: Mix.shell().info("doctor: no fatal findings; #{length(advisories)} advisory note(s)")

  defp verdict(_clean), do: Mix.shell().info("doctor: clean")

  @doc """
  Checks the handle and returns value-free fatal findings and advisories.

  ```elixir
  report = Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.check(
    MyApp.DevKey, {:holder, "holder-key-1"}, true, 1
  )
  {report.fatals, report.advisories}
  #=> {[], []}
  ```
  """
  @spec check(module(), term(), boolean(), 1 | 3 | nil) :: %{
          fatals: [String.t()],
          advisories: [String.t()]
        }
  def check(module, ref, live?, major \\ nil) do
    {report, _key_info} = inspect_handle(module, ref, live?, major)
    report
  end

  @doc """
  Describes the key suite when the handle has a valid snapshot for the requested major.

  ```elixir
  Mix.Tasks.BoundedAuthorityReportAdapter.Doctor.shape_report(
    MyApp.DevKey, {:holder, "holder-key-1"}, 1
  )
  #=> "key type: Ed25519 (major-1 surface)"
  ```
  """
  @spec shape_report(module(), term(), 1 | 3 | nil) :: String.t() | nil
  def shape_report(module, ref, major) do
    {_report, key_info} = inspect_handle(module, ref, false, major)
    key_info
  end

  defp inspect_handle(module, ref, live?, major) do
    with [] <- callback_fatals(module),
         {:ok, snapshot} <- Custody.snapshot({module, ref}, :either),
         suite = Custody.key_suite(snapshot.public_key),
         :ok <- check_suite(suite, major),
         {:ok, _thumbprint} <- Adapter.public_key_thumbprint(snapshot.public_key) do
      {fatals, advisories} = check_purposes(snapshot, suite, live?)
      {%{fatals: fatals, advisories: advisories}, key_info(suite)}
    else
      [_ | _] = findings ->
        {%{fatals: findings, advisories: []}, nil}

      {:error, :invalid_key_handle} ->
        {%{
           fatals: ["key_snapshot/1 rejected or returned an invalid key id, key or purpose list"],
           advisories: []
         }, nil}

      {:error, :wrong_suite} ->
        {%{fatals: ["wrong key type for --major #{major}"], advisories: []}, nil}

      {:error, :invalid} ->
        {%{fatals: ["could not derive the public key thumbprint"], advisories: []}, nil}
    end
  end

  defp callback_fatals(module) do
    if Code.ensure_loaded?(module) do
      for {name, arity} <- @required_callbacks,
          not function_exported?(module, name, arity),
          do: "missing required callback #{name}/#{arity}"
    else
      ["handle module is not loaded"]
    end
  end

  defp check_suite(_suite, nil), do: :ok
  defp check_suite(:ed25519, 1), do: :ok
  defp check_suite(:p256, 3), do: :ok
  defp check_suite(_suite, _major), do: {:error, :wrong_suite}

  defp key_info(:ed25519), do: "key type: Ed25519 (major-1 surface)"
  defp key_info(:p256), do: "key type: P-256 (major-3 surface)"

  defp check_purposes(snapshot, suite, live?) do
    advisories =
      case snapshot.purposes do
        [] -> ["the snapshot declares no signing purposes"]
        _ -> []
      end

    case {live?, :diagnostic_probe in snapshot.purposes} do
      {false, _} ->
        {[], advisories}

      {true, false} ->
        {[], ["--live skipped: the key version lacks :diagnostic_probe" | advisories]}

      {true, true} ->
        {fatals, probe_advisories} = live_probe(snapshot, suite)
        {fatals, advisories ++ probe_advisories}
    end
  end

  defp live_probe(snapshot, suite) do
    message = Custody.diagnostic_probe()

    positive =
      with {:ok, signature} <- Custody.sign(%{snapshot | purpose: :diagnostic_probe}, message) do
        probe_verdict({suite, snapshot.public_key}, message, signature)
      end

    refused? = Custody.refuses_relabelled_probe?(snapshot)

    probe_fatals =
      case positive do
        {:ok, _high_s?} -> []
        _ -> ["--live diagnostic signature failed verification against the snapshot's public key"]
      end

    refusal_fatals =
      case refused? do
        true ->
          []

        _ ->
          [
            "--live the custodian did not explicitly refuse the probe under a real signing purpose"
          ]
      end

    advisories =
      case positive do
        {:ok, true} -> ["--live ES256 diagnostic signature has high S"]
        _ -> []
      end

    {probe_fatals ++ refusal_fatals, advisories}
  end

  # Verify against the captured public key and report whether ES256 needed normalization.
  defp probe_verdict({:ed25519, public_key}, message, signature) do
    if BoundedAuthorityProtocol.Ed25519.verify_strict(message, signature, public_key) do
      {:ok, false}
    else
      :error
    end
  rescue
    _backend_failure -> :error
  catch
    _kind, _reason -> :error
  end

  defp probe_verdict({:p256, public_key}, message, signature) do
    with :ok <- probe_canonical(signature),
         true <-
           :crypto.verify(
             :ecdsa,
             :sha256,
             message,
             der_signature(signature),
             [public_key, :prime256v1]
           ) do
      {:ok, probe_high_s?(signature)}
    else
      _ -> :error
    end
  rescue
    _backend_failure -> :error
  catch
    _kind, _reason -> :error
  end

  @ec_n 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
  @ec_half_n div(@ec_n, 2)

  # The probe accepts any VALID spelling (high or low S): it reports high-S
  # as an advisory rather than a failure, because the adapter normalizes.
  defp probe_canonical(<<r::binary-32, s::binary-32>>) do
    ri = :binary.decode_unsigned(r)
    si = :binary.decode_unsigned(s)

    if ri > 0 and ri < @ec_n and si > 0 and si < @ec_n,
      do: :ok,
      else: :error
  end

  defp probe_canonical(_), do: :error

  defp probe_high_s?(<<_r::binary-32, s::binary-32>>),
    do: :binary.decode_unsigned(s) > @ec_half_n

  # Minimal-octet DER for the ECDSA backend (an internal spelling only; same
  # construction the adapter's v3 tail uses).
  defp der_signature(<<r::binary-32, s::binary-32>>) do
    body = der_integer(r) <> der_integer(s)
    <<48, der_length(byte_size(body))::binary, body::binary>>
  end

  defp der_integer(bytes) do
    minimal = trim_leading_zeros(bytes, 0)
    first = :binary.first(minimal)

    content =
      if first >= 0x80 do
        <<0>> <> minimal
      else
        minimal
      end

    <<2, der_length(byte_size(content))::binary, content::binary>>
  end

  defp trim_leading_zeros(<<0, rest::binary>>, acc) when acc < 31,
    do: trim_leading_zeros(rest, acc + 1)

  defp trim_leading_zeros(bytes, _acc) when bytes != <<>>,
    do: bytes

  defp der_length(len) when len < 128, do: <<len>>

  defp fetch_module(opts) do
    case Keyword.fetch(opts, :handle) do
      {:ok, name} -> {:ok, Module.concat([name])}
      :error -> {:error, "--handle <Module> is required"}
    end
  end

  # Malformed flags (e.g. --major bogus, --major 3.0, a bare --major) must
  # be fatal usage errors, not silently dropped to the permissive default
  # (a review finding).
  defp reject_invalid_options([]), do: :ok

  defp reject_invalid_options(invalid) do
    {:error, "unrecognized or malformed option(s): #{inspect(invalid)}"}
  end

  defp fetch_major(opts) do
    case Keyword.get(opts, :major) do
      nil -> {:ok, nil}
      major when major in @valid_majors -> {:ok, major}
      _invalid -> {:error, "--major must be 1 or 3"}
    end
  end

  defp fetch_ref(opts) do
    case Keyword.fetch(opts, :ref) do
      {:ok, term} ->
        {ref, _binding} = Code.eval_string(term)
        ref

      :error ->
        :doctor_ref
    end
  end
end

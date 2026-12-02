defmodule BoundedAuthorityReportAdapter.DocsCurrencyTest do
  @moduledoc """
  Doc-currency tripwires: the guides cannot drift from the code they describe.

    * every error atom in the reference exists in a lib @type error set and vice versa;
    * every backticked `fun/arity` identifier in usage-rules.md resolves
      against the adapter's exported functions, its behavior callbacks, or a
      named module;
    * the README's local links point to ExDoc extras;
    * the dep requirements shown in getting-started AND the README's install
      block are satisfied by the current package version (the README's pin
      drifted three releases before this tripwire covered it).

  Missing error rows and unresolved function references fail these checks.
  """

  use ExUnit.Case, async: true

  @adapter BoundedAuthorityReportAdapter
  @error_types [
    :sign_error,
    :anchor_sign_error,
    :grant_sign_error,
    :transition_sign_error,
    :content_assertion_sign_error,
    :action_approval_sign_error
  ]

  test "every documented error table atom exists in a lib error @type and vice versa" do
    lib_source = File.read!("lib/bounded_authority_report_adapter.ex")
    doc = File.read!("documentation/topics/reference/errors.md")

    lib_atoms =
      for type <- @error_types,
          atom <- type_atoms(lib_source, type),
          into: MapSet.new(),
          do: atom

    doc_atoms =
      Regex.scan(~r/^\|\s*`:(\w+)`\s*\|/m, doc)
      |> Enum.map(fn [_, atom] -> String.to_atom(atom) end)
      |> MapSet.new()

    # The error TABLE atoms are the per-set union the doc must cover.
    assert MapSet.subset?(doc_atoms, lib_atoms),
           "errors.md documents atoms absent from the lib @types: " <>
             "#{inspect(MapSet.difference(doc_atoms, lib_atoms) |> MapSet.to_list())}"

    missing = MapSet.difference(lib_atoms, doc_atoms)

    # :invalid_key_handle / :signing_failed / :producer_error appear once in the
    # shared table (not per-set), and the producer tuple is documented as
    # `{:producer_error, :invalid}`: special-shaped, not a bare row atom.
    assert Enum.sort(MapSet.to_list(missing)) == [:producer_error],
           "lib error atoms missing from errors.md: #{inspect(MapSet.to_list(missing))}"

    assert doc =~ "{:producer_error, :invalid}",
           "the producer tuple's fixed shape must be documented verbatim"
  end

  test "function references in the usage rules, recipes and current stability contract resolve" do
    doc =
      File.read!("usage-rules.md") <>
        "\n" <>
        File.read!("documentation/how-to/recipes.md") <>
        "\n" <>
        current_stability_contract()

    # Migration history documents the old versions, including callbacks removed in 2.0.
    # `Module.Sub.fun/arity` or bare `fun/arity` in backticks.
    identifiers =
      Regex.scan(~r/`([A-Za-z_][\w.]*\.)?([a-z_]\w*)\/(\d+)`/, doc)
      |> Enum.map(fn [_, module_prefix, fun, arity] ->
        {case module_prefix do
           "" -> nil
           p -> p && String.trim_trailing(p, ".")
         end, String.to_atom(fun), String.to_integer(arity)}
      end)

    identifiers = Enum.reject(identifiers, &match?({_m, _f, 0}, &1))

    assert identifiers != [], "no identifiers found. The scan itself is broken"

    # Arity-exact: {fun, arity} pairs, not bare names. Arity-0 tokens are
    # excluded: in these docs they are TYPE names (`sign_error/0`, ...), not
    # functions: the errors.md atom tripwire covers those; the telemetry
    # arity-0 functions are module-qualified so they survive the filter.
    callbacks = @adapter.behaviour_info(:callbacks)

    for {module_prefix, fun, arity} <- identifiers do
      module = resolve_module(module_prefix, fun)
      # function_exported?/3 does not autoload: load the target first.
      Code.ensure_loaded!(module)

      cond do
        module == @adapter and {fun, arity} in callbacks ->
          # A behavior callback (the handle's contract), declared not defined.
          :ok

        function_exported?(module, fun, arity) ->
          :ok

        true ->
          flunk(
            "usage-rules.md references #{module}.#{fun}/#{arity} but it is neither an " <>
              "exported function nor a behaviour callback. The doc drifted from the code"
          )
      end
    end
  end

  test "the README's local links point to ExDoc extras" do
    extras = documented_paths()
    readme = File.read!("README.md")
    links = for [_, path] <- Regex.scan(~r/\]\(([\w\/.-]+)(?:#[^)]*)?\)/, readme), do: path

    assert "documentation/tutorials/getting-started.md" in links

    for path <- links do
      assert path in extras, "#{path} is linked from the README but missing from ExDoc"
    end
  end

  test "the dep requirements in getting-started and the README accept the current version" do
    version = Mix.Project.config()[:version]

    for path <- ["documentation/tutorials/getting-started.md", "README.md"] do
      doc = File.read!(path)

      [_, requirement] = Regex.run(~r/\{:bounded_authority_report_adapter, "~> ([\d.]+)"\}/, doc)

      assert Version.match?(version, "~> #{requirement}"),
             "#{path} shows ~> #{requirement} but the package version is #{version}"
    end
  end

  test "compatibility names the stability policy and shipped dependency requirements" do
    compatibility = File.read!("documentation/topics/reference/compatibility.md")
    assert compatibility =~ "upgrading.md#stability-contract"
    assert current_stability_contract() =~ "requires a major version"

    for dep <- Mix.Project.config()[:deps] do
      {name, requirement, options} =
        case dep do
          {name, requirement} ->
            {name, requirement, []}

          {name, requirement, options} ->
            {name, requirement, options}
        end

      if Keyword.get(options, :runtime, true) do
        role =
          if Keyword.get(options, :optional, false),
            do: "Optional dependency",
            else: "Required at runtime"

        row = ~r/^\| `#{name}` \| `#{Regex.escape(requirement)}` \| [^|]+ \| #{role}/m

        assert compatibility =~ row,
               "compatibility.md must describe #{name}'s actual requirement and role"
      end
    end
  end

  @contributor_requirements [
    "test/bounded_authority_report_adapter/protocol_private_api_test.exs",
    "test/bounded_authority_report_adapter/dependency_direction_test.exs",
    "scripts/check-bap-drift.sh",
    "](documentation/topics/reference/compatibility.md)",
    "`scripts/toolchain.sh`",
    "Developer Certificate of Origin sign-off (`git commit -s`)",
    "](IPR.md)."
  ]

  test "the contributor guide retains protocol, dependency and environment rules" do
    assert_contributor_guidance!(File.read!("CONTRIBUTING.md"))
  end

  for required <- @contributor_requirements do
    test "the contributor guard rejects deletion of #{required}" do
      guide = File.read!("CONTRIBUTING.md") |> String.replace(~r/\s+/, " ")
      required = unquote(required)
      assert_contributor_guidance!(guide)
      mutant = String.replace(guide, required, "[removed]")
      assert mutant != guide

      error =
        assert_raise ExUnit.AssertionError, fn -> assert_contributor_guidance!(mutant) end

      assert error.message =~ required
    end
  end

  test "the 0.11.0 CHANGELOG and upgrading notes cover its breaking changes" do
    [_before, zero_11] = String.split(File.read!("CHANGELOG.md"), "## [0.11.0]", parts: 2)
    [zero_11 | _older] = String.split("[0.11.0]" <> zero_11, ~r/^## /m)
    zero_11 = String.replace(zero_11, ~r/\s+/, " ")

    assert zero_11 =~ ~r/\A\[0\.11\.0\]: 2026-/
    assert zero_11 =~ "### Breaking changes"

    for change <- ["`nil`", "unknown option key", "keyword list"] do
      assert zero_11 =~ change, "the breaking-changes block must cover #{change}"
    end

    refute zero_11 =~ "keeps the defaults",
           "the CHANGELOG still says a non-map options value keeps the defaults"

    [_before, upgrading] =
      String.split(File.read!("documentation/how-to/upgrading.md"), "## 0.11.0", parts: 2)

    [upgrading, _older] = String.split(upgrading, "\n## ", parts: 2)
    upgrading = String.replace(upgrading, ~r/\s+/, " ")

    assert upgrading =~ "Breaking changes"
    refute upgrading =~ "No API, wire or error change"
  end

  test "SECURITY.md sends reporters to GitHub private vulnerability reporting" do
    security = File.read!("SECURITY.md") |> String.replace(~r/\s+/, " ")

    assert security =~ "Report a vulnerability"
    assert security =~ "https://github.com/baselabs/bounded_authority_report_adapter/security"

    assert security =~
             "https://github.com/baselabs/bounded_authority_report_adapter/security/advisories/new"
  end

  test "the adapter identifies its steward and publishes its IP statement with the docs" do
    notice_header = """
    Bounded Authority Report Adapter
    Copyright 2026 BaseLabs Holdings LLC

    This product includes software developed by BaseLabs Holdings LLC
    (https://github.com/baselabs).
    """

    assert String.starts_with?(File.read!("NOTICE"), notice_header)
    assert File.read!("LICENSE") =~ "   Copyright 2026 BaseLabs Holdings LLC\n"
    assert "IPR.md" in Mix.Project.config()[:docs][:extras]
    assert File.read!("README.md") =~ "](IPR.md) for contributions and use of the name."
  end

  test "the docs describe how mix ci reports failure as it behaves" do
    # `mix ci` runs its steps in order in one VM. Some failing steps end the run at once,
    # but others (the test suite among them) record a non-zero exit status and let the
    # later steps run, so the run does not stop at the first failure. Whatever failed,
    # the run exits non-zero.
    guide = File.read!("CONTRIBUTING.md") |> String.replace(~r/\s+/, " ")

    refute guide =~ ~r/(aborts|stops) at the first (red|failing) step/i,
           "mix ci can continue after a failing step"

    assert guide =~ "exits non-zero if any step failed"
  end

  test "the docs build documents the lib/ modules and none of test/support/" do
    # CI runs `mix docs` under MIX_ENV=test, which compiles test/support/ too.
    filter = Mix.Project.config()[:docs][:filter_modules]

    for module <- [
          BoundedAuthorityReportAdapter,
          BoundedAuthorityReportAdapter.V3,
          BoundedAuthorityReportAdapter.Telemetry,
          Mix.Tasks.BoundedAuthorityReportAdapter.Doctor
        ] do
      assert filter.(module, %{}), "#{inspect(module)} must be documented"
    end

    for module <- [
          BoundedAuthorityReportAdapter.TestKeys,
          BoundedAuthorityReportAdapter.Keys.RawKey,
          BoundedAuthorityReportAdapter.TestHandles
        ] do
      refute filter.(module, %{}), "#{inspect(module)} is test support and must not be documented"
    end
  end

  test "the landing page's Hex badge names the current package version" do
    version = Mix.Project.config()[:version]
    site = File.read!("site/index.html")

    badges = Regex.scan(~r/<li>hex (\d+\.\d+\.\d+[^<]*)<\/li>/, site)
    assert badges != [], "site/index.html has no Hex version badge; the scan is broken"

    for [_badge, shown] <- badges do
      assert shown == version,
             "site/index.html shows hex #{shown} but mix.exs is #{version}; move the badge " <>
               "in the release commit"
    end
  end

  test "README fits registry rendering and every guide and notebook is an ExDoc extra" do
    readme = File.read!("README.md")
    assert byte_size(readme) < 65_536
    assert length(String.split(String.trim_trailing(readme), "\n")) <= 150

    config = Mix.Project.config()[:docs]
    assert {"README.md", title: "Home"} in config[:extras]

    guides = Path.wildcard("documentation/**/*.{md,livemd}")
    assert guides != []
    extras = documented_paths()
    extras = Enum.filter(extras, &String.starts_with?(&1, "documentation/"))
    assert Enum.sort(guides) == Enum.sort(extras)

    groups = Enum.map(Keyword.keys(config[:groups_for_extras]), &Atom.to_string/1)
    assert groups == ["Tutorials", "Topics", "How-to", "Reference", "Project"]
  end

  ## helpers

  defp documented_paths do
    Enum.map(Mix.Project.config()[:docs][:extras], fn
      {path, _options} -> path
      path -> path
    end)
  end

  defp current_stability_contract do
    guide = File.read!("documentation/how-to/upgrading.md")
    [_, contract] = String.split(guide, "## Stability contract", parts: 2)

    contract
  end

  defp assert_contributor_guidance!(guide) do
    guide = String.replace(guide, ~r/\s+/, " ")

    for required <- @contributor_requirements do
      assert guide =~ required, "CONTRIBUTING.md must document #{required}"
    end
  end

  # The atoms of one @type error set, from the lib source (the source of
  # truth). GENERIC: every :atom in the body is extracted, so a future error
  # atom the docs don't cover reds (an allowlisted scan would pass it silent).
  # :invalid is excluded: it is the shape tag of the fixed
  # {:producer_error, :invalid} tuple, not an error atom of its own.
  defp type_atoms(source, type) do
    case Regex.run(~r/@type #{type} ::(.*?)\n\s*\n/s, source) do
      [_, body] ->
        Regex.scan(~r/:([a-z_]\w*)/i, body)
        |> Enum.map(fn [_, atom] -> String.to_atom(atom) end)
        |> Enum.reject(&(&1 == :invalid))

      nil ->
        flunk("could not locate @type #{type} in the lib source. The scan is broken")
    end
  end

  defp resolve_module(prefix, _fun) do
    case prefix do
      nil -> @adapter
      "" -> @adapter
      # The docs' short form for the adapter's own submodule.
      "Telemetry" -> Module.concat(@adapter, Telemetry)
      dotted -> dotted |> String.split(".") |> Module.concat()
    end
  end
end

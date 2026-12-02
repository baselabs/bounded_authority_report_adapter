defmodule BoundedAuthorityReportAdapter.CiConfigurationTest do
  use ExUnit.Case, async: true

  @edge_dir "examples/edge_agent"
  @toolchain_reader ~s(scripts/toolchain.sh >> "$GITHUB_OUTPUT")
  @installed_check ~s(scripts/toolchain.sh --installed "elixir=$EXPECTED_ELIXIR" "erlang=$EXPECTED_OTP")

  # A public repository runs on GitHub-hosted runners only, on a pinned image.
  @runner "ubuntu-24.04"

  @pinned_action ~r/\A[\w.-]+\/[\w.\/-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+\z/

  test "each Mix build lock override has its removal condition" do
    removal =
      "# Remove when the Elixir pin moves to the first stable release carrying " <>
        "elixir-lang/elixir d3f4cc8."

    for path <- workflows(),
        [_, comment] <- Regex.scan(~r/^(.*)\n[ \t]+MIX_OS_CONCURRENCY_LOCK:/m, File.read!(path)) do
      assert String.trim(comment) == removal,
             "#{path} must put the removal condition immediately above MIX_OS_CONCURRENCY_LOCK"
    end
  end

  test "release checks require source qualification and both projects' checks" do
    jobs = YamlElixir.read_from_file!(".github/workflows/ci.yml")["jobs"]

    assert jobs["hex-qualification"]["needs"] == ~w(gate example livebooks-local)
    assert jobs["package"]["needs"] == "hex-qualification"
    refute Map.has_key?(jobs["hex-qualification"], "if")
  end

  test "BEAM matrix jobs consume the declared compatibility lanes" do
    workflow = File.read!(".github/workflows/ci.yml")
    parsed = YamlElixir.read_from_file!(".github/workflows/ci.yml")
    {output, 0} = System.cmd(Path.expand("scripts/toolchain.sh"), [".tool-versions"])

    for runner <- ["windows-", "macos-"] do
      refute String.contains?(workflow, runner)
      planted = String.replace(workflow, @runner, runner <> "latest", global: false)
      assert String.contains?(planted, runner), "the runner guard fixture changed nothing"
    end

    versions =
      output
      |> String.split("\n", trim: true)
      |> Map.new(fn line ->
        [key, value] = String.split(line, "=", parts: 2)
        {key, value}
      end)

    assert versions["elixir"] == "1.20.2-otp-29"
    assert versions["otp"] == "29.0.3"
    assert versions["erlang"] == versions["otp"]

    assert :json.decode(versions["beam_lanes"]) == [
             %{"elixir" => "1.18.4-otp-27", "otp" => "27.3.4.14"},
             %{"elixir" => "1.19.5-otp-28", "otp" => "28.5.0.3"}
           ]

    [_, _, _, reader, matrix_step | _] = parsed["jobs"]["gate"]["steps"]
    assert reader["id"] == "versions"
    assert reader["run"] == @toolchain_reader

    assert parsed["jobs"]["gate"]["outputs"] == %{
             "beam_matrix" => "${{ steps.matrix.outputs.beam_matrix }}"
           }

    assert matrix_step["id"] == "matrix"

    assert matrix_step["env"] == %{
             "ELIXIR" => "${{ steps.versions.outputs.elixir }}",
             "OTP" => "${{ steps.versions.outputs.otp }}",
             "BEAM_LANES" => "${{ steps.versions.outputs.beam_lanes }}"
           }

    assert build_beam_matrix(matrix_step, versions) == %{
             "include" => [
               %{"elixir" => "1.18.4-otp-27", "otp" => "27.3.4.14"},
               %{"elixir" => "1.19.5-otp-28", "otp" => "28.5.0.3"},
               %{"elixir" => "1.20.2-otp-29", "otp" => "29.0.3"}
             ]
           }

    primary_only = %{"elixir" => "1.21.0-otp-30", "otp" => "30.0.0", "beam_lanes" => "[]"}

    assert build_beam_matrix(matrix_step, primary_only) == %{
             "include" => [%{"elixir" => "1.21.0-otp-30", "otp" => "30.0.0"}]
           }

    jobs = parsed["jobs"]

    for name <- ~w(compatibility-build compatibility coverage dialyzer library-artifacts example) do
      job = jobs[name]
      matrix_source = if name == "coverage", do: "compatibility", else: "gate"

      assert job["runs-on"] == @runner
      assert job["strategy"]["fail-fast"] == false

      assert job["strategy"]["matrix"]["beam"] ==
               "${{ fromJSON(needs.#{matrix_source}.outputs.beam_matrix).include }}"

      setup = Enum.find(job["steps"], &(&1["uses"] == "./.github/actions/setup-beam"))

      assert setup["with"] == %{
               "elixir-version" => "${{ matrix.beam.elixir }}",
               "otp-version" => "${{ matrix.beam.otp }}"
             }
    end

    assert get_in(jobs, ["example", "defaults", "run"]) == %{
             "shell" => "bash",
             "working-directory" => @edge_dir
           }
  end

  test "BEAM setup reads shared outputs and immediately checks the installed pair" do
    setup = YamlElixir.read_from_file!(".github/actions/setup-beam/action.yml")
    steps = setup["runs"]["steps"]
    assert_shared_beam_setup(steps)

    for index <- [0, 2] do
      mutated = List.update_at(steps, index, &Map.put(&1, "run", "true"))
      assert_raise ExUnit.AssertionError, fn -> assert_shared_beam_setup(mutated) end
    end

    [reader, install, check] = steps

    assert_raise ExUnit.AssertionError, fn ->
      assert_shared_beam_setup([reader, check, install])
    end

    for {path, job_name} <- [
          {".github/workflows/ci.yml", "gate"},
          {".github/workflows/ci.yml", "livebooks-local"},
          {".github/workflows/ci.yml", "hex-qualification"},
          {".github/workflows/ci.yml", "package"},
          {".github/workflows/publish.yml", "published-livebooks"}
        ] do
      workflow = YamlElixir.read_from_file!(path)
      job_steps = workflow["jobs"][job_name]["steps"]
      setup_step = Enum.find(job_steps, &(&1["uses"] == "./.github/actions/setup-beam"))
      assert setup_step
      refute Map.has_key?(setup_step, "with")
    end
  end

  test "workflows and composites use no alternate toolchain readers or runtime literals" do
    for path <- workflows() ++ Path.wildcard(".github/actions/**/action.yml") do
      source = path |> File.read!() |> strip_comments()
      refute source =~ ".tool-versions", path
      refute source =~ ~r/\b[\w-]*version-file:/, path
      refute source =~ ~r/\b(?:bash|sh)\s+scripts\/toolchain\.sh/, path
      refute source =~ ~r/\b[\w-]+-version:\s*['"]?\d/, path
    end
  end

  test "publication reads the qualified toolchain before entering the upload environment" do
    jobs = YamlElixir.read_from_file!(".github/workflows/publish.yml")["jobs"]
    verify = jobs["verify-provenance"]

    assert Enum.any?(
             verify["steps"],
             &(&1["run"] == ~s|scripts/toolchain.sh >> "$GITHUB_OUTPUT"|)
           )

    for name <- ["upload", "read-back"] do
      steps = jobs[name]["steps"]
      setup = Enum.find(steps, &String.starts_with?(&1["uses"] || "", "erlef/setup-beam@"))
      assert setup["with"]["version-type"] == "strict"
      assert setup["with"]["elixir-version"] == "${{ needs.verify-provenance.outputs.elixir }}"
      assert setup["with"]["otp-version"] == "${{ needs.verify-provenance.outputs.otp }}"

      drift = Enum.find(steps, &(&1["name"] == "Refuse BEAM runtime drift"))
      assert drift["working-directory"] == "${{ runner.temp }}"
      assert drift["run"] =~ ~s(test "$elixir_version" = "$EXPECTED_ELIXIR")
      assert drift["run"] =~ ~s(test "$otp_version" = "$EXPECTED_OTP")
    end
  end

  test "every job in every workflow runs on the pinned GitHub-hosted image" do
    for path <- workflows(),
        [_, runner] <- Regex.scan(~r/^\s+runs-on: (.+)$/m, File.read!(path)) do
      assert runner == @runner,
             "#{path} runs a job on #{runner}; use #{@runner} (a public repository never " <>
               "uses an organization runner, and a floating image changes under the job)"
    end
  end

  test "external actions are release-pinned and local composites are inspected too" do
    uses =
      for path <- workflows() ++ Path.wildcard(".github/actions/**/action.yml"),
          [_, ref] <- Regex.scan(~r/^\s+(?:- )?uses: ([^\n]+)/m, File.read!(path)),
          do: {path, ref}

    assert length(uses) >= 10, "the uses: scan found #{length(uses)} actions; it is broken"

    for {path, ref} <- uses do
      if String.starts_with?(ref, "./") do
        assert ref in ["./.github/actions/setup-beam", "./.github/workflows/supply-chain.yml"]
        path = if String.ends_with?(ref, ".yml"), do: ref, else: Path.join(ref, "action.yml")
        assert File.regular?(path)
      else
        assert ref =~ @pinned_action or
                 ref =~ ~r|\Abaselabs/\.github/\.github/actions/hex-publish@[0-9a-f]{40}\z|,
               "#{path} uses #{ref}; pin it to a 40-hex commit SHA"
      end
    end

    # Non-vacuity: a tag reference fails the same pattern.
    refute "actions/attest@v4" =~ @pinned_action
    refute "actions/checkout@v4.4.0" =~ @pinned_action
  end

  test "the gate and the covering command share one script that audits both locks" do
    workflow = YamlElixir.read_from_file!(".github/workflows/ci.yml")
    gate_steps = workflow["jobs"]["gate"]["steps"]
    gate = File.read!("scripts/quality_gate.sh")
    covering = File.read!("scripts/quality.sh")

    assert Enum.at(gate_steps, 2)["run"] == "python3 scripts/covering_parity.py check"
    assert Enum.any?(gate_steps, &(&1["run"] == "bash scripts/quality_gate.sh"))
    assert Mix.Project.config()[:aliases][:ci] == ["cmd bash scripts/quality.sh"]
    assert covering =~ ~s(export QUALITY_BASE="$base"\npython3 scripts/covering_parity.py gate)
    assert gate =~ ~S("${1:-${QUALITY_BASE:-origin/master}}")

    [_, audit] = String.split(gate, "lint_and_audit() {", parts: 2)
    [audit, calls] = String.split(audit, "\n}\n", parts: 2)
    assert audit =~ "deps.audit"
    assert audit =~ "run mix hex.audit"
    assert calls =~ ~r/^lint_and_audit$/m
    assert calls =~ "(cd #{@edge_dir} && lint_and_audit)"
  end

  test "pushes that change only Markdown or docs still run CI" do
    # The doc-sample, docs-currency, Livebook and vocabulary tests read the guides.
    workflow = File.read!(".github/workflows/ci.yml")

    refute workflow =~ "paths-ignore",
           "ci.yml skips some paths, but the tests read documentation files"
  end

  test "local notebooks and rendered links qualify; published notebooks run after upload" do
    workflow = File.read!(".github/workflows/ci.yml")
    covering = File.read!("scripts/quality.sh")
    [_, qualified] = String.split(workflow, "\n  qualified:", parts: 2)

    assert workflow =~ "  livebooks-local:"
    assert workflow =~ "run: elixir scripts/check_livebooks.exs --local"
    assert qualified =~ "livebooks-local"
    assert covering =~ "elixir scripts/check_livebooks.exs --local"
    assert workflow =~ "run: python3 scripts/check_doc_links.py doc"

    # Qualification never installs this package from Hex: a version commit names a
    # version Hex does not serve yet, so it could never land.
    refute workflow =~ "--published"
    refute covering =~ "--published"

    publish = YamlElixir.read_from_file!(".github/workflows/publish.yml")["jobs"]
    published = publish["published-livebooks"]
    assert published["needs"] == "read-back"
    assert published["if"] == publish["upload"]["if"]
    refute Map.has_key?(published, "environment")
    refute inspect(published) =~ "secrets."

    assert Enum.any?(
             published["steps"],
             &(&1["run"] == "elixir scripts/check_livebooks.exs --published")
           )
  end

  defp workflows, do: Path.wildcard(".github/workflows/*.yml")

  defp build_beam_matrix(step, versions) do
    {output, 0} =
      System.cmd("bash", ["-euo", "pipefail", "-c", step["run"]],
        env: [
          {"ELIXIR", versions["elixir"]},
          {"OTP", versions["otp"]},
          {"BEAM_LANES", versions["beam_lanes"]},
          {"GITHUB_OUTPUT", "/dev/stdout"}
        ]
      )

    assert "beam_matrix=" <> matrix = String.trim(output)
    :json.decode(matrix)
  end

  defp assert_shared_beam_setup(steps) do
    assert [reader, install, check] = steps
    assert reader["id"] == "versions"
    assert reader["run"] == @toolchain_reader
    assert reader["working-directory"] == "${{ github.workspace }}"
    assert install["uses"]
    assert String.starts_with?(install["uses"], "erlef/setup-beam@")

    versions = %{
      "elixir-version" => "${{ inputs.elixir-version || steps.versions.outputs.elixir }}",
      "otp-version" => "${{ inputs.otp-version || steps.versions.outputs.otp }}"
    }

    assert install["with"] ==
             Map.merge(versions, %{"version-type" => "strict", "install-hex" => false})

    assert check["working-directory"] == "${{ github.workspace }}"
    assert check["run"] == @installed_check

    assert check["env"] == %{
             "EXPECTED_ELIXIR" => versions["elixir-version"],
             "EXPECTED_OTP" => versions["otp-version"]
           }
  end

  defp strip_comments(text), do: Regex.replace(~r/^\s*#[^\n]*$/m, text, "")
end

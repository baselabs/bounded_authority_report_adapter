defmodule BoundedAuthorityReportAdapter.MixProject do
  use Mix.Project

  @version "2.1.0"
  @protocol_release {:bounded_authority_protocol, "~> 2.3"}
  @source_url "https://github.com/baselabs/bounded_authority_report_adapter"

  def project do
    [
      app: :bounded_authority_report_adapter,
      version: @version,
      # Supported Elixir line: the range admits the supported
      # minors (1.18/1.19/1.20) and Mix refuses anything outside it at
      # compile. The supported OTP-major set ({27..29}) is enforced by
      # config/config.exs: 25/26 are excluded: the protocol package's
      # codecs decode through :json, which enters stdlib in OTP 27.
      # LOCKSTEP: this range, that set, .tool-versions, and the CI matrix
      # lanes move together in ONE commit.
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      # The coverage floor is the MEASURED total, re-pinned at every change
      # that moves it (never aspirational; pinned just under the measured
      # number: Mix compares the RAW ratio, whose hidden decimals round up
      # for display, so an exact display-value pin can flake).
      test_coverage: [summary: [threshold: 77.5]],
      # PLT lives under _build (gitignored, cache-friendly).
      dialyzer: [
        plt_core_path: "_build/plts",
        plt_local_path: "_build/plts",
        # :mix so the install task's Mix.Task behaviour callbacks resolve in the
        # PLT (the conditional-def pattern dialyzes clean with it); :earmark_parser
        # because the test-support documentation parser calls it at test time only.
        plt_add_apps:
          [:mix, :earmark_parser] ++
            if(Mix.env() == :test, do: [:agent_blueprint_protocol], else: [])
      ],
      deps: deps(),
      package: package(),
      docs: docs(),
      name: "Bounded Authority Report Adapter",
      description:
        "Signer for the Bounded Authority Protocol: signs grants, holder proofs, delegation, " <>
          "budgets, file and query proofs, responses, approvals and agent session statements " <>
          "through your key handle. Keep private keys behind caller-owned key callbacks.",
      source_url: @source_url,
      homepage_url: @source_url,
      aliases: aliases()
    ]
  end

  # Run "mix help compile.app" to learn about applications.
  def application do
    [
      extra_applications: [:crypto]
    ]
  end

  defp aliases do
    [
      "sbom.generate": ["run --no-start scripts/generate_release_sbom.exs"],
      "privacy.hooks": ["cmd python3 scripts/test_private_identifier_guard.py"],
      ci: ["cmd bash scripts/quality.sh"]
    ]
  end

  # test/support/ holds the reference key-handle impl (Keys.RawKey) + test-only
  # keypair fixtures: compiled ONLY in :test so the {pub, priv} reference impl
  # does not ship in the artifact: a key-in-process-memory handle in lib/ would
  # invite exactly the key custody this library exists to keep out of process.
  defp elixirc_paths(:test), do: ["lib/", "test/support/"]
  defp elixirc_paths(_env), do: ["lib/"]

  # Required runtime dependencies are the public protocol package and telemetry.
  # Igniter is optional installer support; authority-runtime and transport
  # dependencies are excluded by the dependency-direction test.
  defp deps do
    [
      # Runtime: the telemetry event surface (:telemetry.execute). Zero transitive
      # deps; the emitter is shape-validated and value-free
      # (lib/bounded_authority_report_adapter/telemetry.ex).
      {:telemetry, "~> 1.3"},
      # The floor supplies the content and approval producers and the torsion-free
      # Ed25519 key check, alongside the canonicality and selector checks from earlier releases.
      # Protocol minors are additive or soundness repairs. The range stops at the next major.
      # Update the dependency wall's range probes and both Hex locks when this range moves.
      @protocol_release,
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      # The install task (lib/mix/tasks) uses Igniter when present; the file
      # compiles to a Mix.raise fallback without it.
      # No `only:`: the optional edge must order igniter BEFORE this package
      # in consumer builds, or lib/mix/tasks compiles its no-igniter fallback.
      {:igniter, "~> 0.8", optional: true},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.34", only: [:dev, :test], runtime: false},
      {:earmark_parser, "~> 1.4", only: [:dev, :test], runtime: false},
      {:mix_audit, "~> 2.1", only: [:dev, :test], runtime: false},
      # CycloneDX generation uses sbom.generate: mix run --no-start starts only
      # sbom's dependency applications except code-only hex_core, then its
      # supervisor and CLI. This avoids hex_core's :ssh application dependency.
      {:sbom, "~> 0.12.1", only: [:dev, :test], runtime: false},
      # Checks signed terminal receipts with the package that defines them.
      {:agent_blueprint_protocol, "~> 1.0", only: :test, runtime: false}
    ]
  end

  defp package do
    [
      maintainers: ["rjpalermo"],
      files: [
        "lib",
        ".formatter.exs",
        "mix.exs",
        "README.md",
        "CHANGELOG.md",
        "CODE_OF_CONDUCT.md",
        "CONTRIBUTING.md",
        "IPR.md",
        "LICENSE",
        "NOTICE",
        "SECURITY.md",
        "usage-rules.md",
        "examples/files/signing-flow.svg",
        "documentation"
      ],
      licenses: ["Apache-2.0"],
      links: %{
        "GitHub" => @source_url,
        "Changelog" => "#{@source_url}/blob/master/CHANGELOG.md"
      }
    ]
  end

  @doc false
  def documented_module?(module, _metadata) do
    source = module.module_info(:compile)[:source] |> to_string()
    String.starts_with?(source, Path.join(__DIR__, "lib") <> "/")
  end

  defp docs do
    [
      main: "readme",
      source_ref: "baselabs_bounded_authority_report_adapter-v#{@version}",
      # The Markdown formatter emits llms.txt beside the HTML.
      formatters: ["html", "markdown"],
      source_url: @source_url,
      assets: %{"examples/files" => "files"},
      # CI builds the docs under MIX_ENV=test, which also compiles test/support/; only the
      # modules compiled from lib/ are documented.
      filter_modules: &documented_module?/2,
      groups_for_modules: [
        Signing: [
          BoundedAuthorityReportAdapter,
          BoundedAuthorityReportAdapter.V2,
          BoundedAuthorityReportAdapter.V3
        ],
        Custody: [BoundedAuthorityReportAdapter.Custody],
        Observability: [BoundedAuthorityReportAdapter.Telemetry],
        "Mix tasks": [
          Mix.Tasks.BoundedAuthorityReportAdapter.Install,
          Mix.Tasks.BoundedAuthorityReportAdapter.Doctor
        ]
      ],
      groups_for_extras: [
        Tutorials: ~r"^README\.md$|^documentation/tutorials/",
        Topics: ~r"^documentation/topics/concepts/",
        "How-to": ~r"^documentation/how-to/",
        Reference: ~r"^documentation/topics/reference/|^usage-rules\.md$",
        Project: [
          "CHANGELOG.md",
          "CONTRIBUTING.md",
          "IPR.md",
          "SECURITY.md",
          "CODE_OF_CONDUCT.md",
          "LICENSE",
          "NOTICE"
        ]
      ],
      extras: [
        {"README.md", title: "Home"},
        "documentation/tutorials/getting-started.md",
        "documentation/tutorials/notebooks.md",
        {"documentation/tutorials/notebooks/holder-request.livemd",
         filename: "nb-holder-request"},
        {"documentation/tutorials/notebooks/issuer-grants.livemd", filename: "nb-issuer-grants"},
        {"documentation/tutorials/notebooks/es256-custody.livemd", filename: "nb-es256-custody"},
        {"documentation/tutorials/notebooks/anchors-and-rotation.livemd",
         filename: "nb-anchors-and-rotation"},
        {"documentation/tutorials/notebooks/content-assertions.livemd",
         filename: "nb-content-assertions"},
        {"documentation/tutorials/notebooks/local-loopback.livemd",
         filename: "nb-local-loopback"},
        {"documentation/tutorials/notebooks/production-preflight.livemd",
         filename: "nb-production-preflight"},
        {"documentation/tutorials/notebooks/offline-delegation-and-budgets.livemd",
         filename: "nb-offline-delegation-and-budgets"},
        {"documentation/tutorials/notebooks/files-queries-and-responses.livemd",
         filename: "nb-files-queries-and-responses"},
        {"documentation/tutorials/notebooks/agent-client-protocol.livemd",
         filename: "nb-agent-client-protocol"},
        "documentation/topics/concepts/signing-boundary.md",
        "documentation/topics/concepts/holder-requests.md",
        "documentation/topics/concepts/grants-and-roles.md",
        "documentation/topics/concepts/key-custody.md",
        "documentation/topics/concepts/content-assertions.md",
        "documentation/topics/concepts/security.md",
        "documentation/how-to/framework-integration.md",
        "documentation/how-to/offline-delegation-and-budgets.md",
        "documentation/how-to/files-queries-and-responses.md",
        "documentation/how-to/sign-agent-client-protocol.md",
        "documentation/how-to/anchors-and-rotation.md",
        "documentation/how-to/local-loopback.md",
        "documentation/how-to/operations.md",
        "documentation/how-to/recipes.md",
        "documentation/how-to/testing.md",
        "documentation/how-to/upgrading.md",
        "documentation/topics/reference/compatibility.md",
        "documentation/topics/reference/errors.md",
        "documentation/topics/reference/telemetry.md",
        "documentation/topics/reference/faq.md",
        "documentation/topics/reference/glossary.md",
        "documentation/topics/reference/cheatsheet.md",
        "usage-rules.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "IPR.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "LICENSE",
        "NOTICE"
      ]
    ]
  end
end

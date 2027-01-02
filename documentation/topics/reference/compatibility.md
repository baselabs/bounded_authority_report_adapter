# Compatibility

Use this page to select the adapter, runtime and dependencies for your Elixir application.
For changes to an existing integration, follow the [upgrading guide](../../how-to/upgrading.md).

| Component | Supported range | Floor | Reason |
|---|---|---|---|
| Bounded Authority Report Adapter | Current 2.x release line | 2.0.0 | Security fixes land in the latest release of the current major. |
| Elixir | 1.18, 1.19 and 1.20 | 1.18 | Qualification covers these toolchain lanes. |
| Erlang/OTP | 27 through 29 | 27 | The protocol codecs use the standard library's `:json` module. |
| `bounded_authority_protocol` | `~> 2.3` | 2.3.0 | Required at runtime for canonical signing inputs, assembly and verification, including the ES256 role-attestation profile. |
| `telemetry` | `~> 1.3` | 1.3.0 | Required at runtime for value-free signing events. |
| `igniter` | `~> 0.8` | 0.8.0 | Optional dependency for scaffolding a key handle. |

See [Hex](https://hex.pm/packages/bounded_authority_report_adapter) for available
releases. Mix uses your application's lockfile to select the concrete dependency versions.
Use the [qualified toolchain pins](https://github.com/baselabs/bounded_authority_report_adapter/blob/master/.tool-versions)
when reproducing qualification.

The package version and the protocol contract major are independent. Use the root module for
Ed25519 (contract-major 1), `BoundedAuthorityReportAdapter.V2` for Ed25519 grants with number
limits (contract-major 2), or `BoundedAuthorityReportAdapter.V3` for ES256 (contract-major 3).
See [key custody](../concepts/key-custody.md#signature-suites) for the key and signature
formats and the [stability contract](../../how-to/upgrading.md#stability-contract) for
public API guarantees.

## Security advisories

| Affected component | Range | Fixed floor | Reason |
|---|---|---|---|
| Bounded Authority Report Adapter | `< 0.10.0` | 0.10.0 | Strict Ed25519 signing key validation. [GHSA-q9hh-mwwh-6cg6](https://github.com/baselabs/bounded_authority_report_adapter/security/advisories/GHSA-q9hh-mwwh-6cg6) |

The advisory floor identifies the historical fix. Use the current release line for new installations.

# Sign telemetry

Use this reference to attach telemetry handlers to an Elixir signer. The adapter emits
value-free events for every signing function. The application attaches its own handlers.

## Events

| Event | Measurements | Metadata |
|---|---|---|
| `[:bounded_authority_report_adapter, :sign, :start]` | `%{count: 1}` | `%{object: object}` |
| `[:bounded_authority_report_adapter, :sign, :stop]` | `%{duration: native_monotonic_delta}` | `%{object: object, result_class: result_class}` |

`duration` is the monotonic time delta of the whole signing span (entry point
to closed-atom return), in `:erlang.monotonic_time/0` units: aggregate only,
never per-callback timing. A split for each custody operation would show which one was slow or
failing.

## The closed axes

Objects (one per object kind):

| Object | Entry point |
|---|---|
| `:report` | `sign_report/3` |
| `:anchor` | `sign_anchor/3` |
| `:grant` | `sign_grant/3`, `BoundedAuthorityReportAdapter.V3.sign_attested_grant/3` |
| `:key_transition` | `sign_key_transition/3` |
| `:local_loopback_report` | `sign_local_loopback_report/3` |
| `:content_assertion` | `sign_content_assertion/3` |
| `:action_approval` | `sign_action_approval/3` |
| `:offline_grant` | `sign_offline_grant/3` |
| `:delegated_grant` | `sign_delegated_grant/3` |
| `:budget_window` | `sign_budget_window/3` |
| `:budget_assertion` | `sign_budget_assertion/3` |
| `:signed_response` | `sign_signed_response/3` |
| `:detached_artifact` | `sign_detached_artifact/3` |
| `:query_projection` | `sign_query_projection/3` |
| `:permission_answer` | `sign_permission_answer/3` |
| `:session_proof` | `sign_session_proof/3` |
| `:enforcement_acknowledgment` | `sign_enforcement_acknowledgment/3` |
| `:terminal_receipt` | `sign_terminal_receipt/3` |

An entry point on `BoundedAuthorityReportAdapter.V2` or `BoundedAuthorityReportAdapter.V3`
with a namesake on the root module emits the same object as that function.

Result classes (the classified outcome of a span):

| Class | Meaning | What to alert on |
|---|---|---|
| `:ok` | The signing round-trip returned `{:ok, _}`. | Baseline; alert when the rate drops. |
| `:invalid_input` | The object failed input validation, including report holder-key and grant-window mismatches. | Tracks refused inputs. |
| `:invalid_key_handle` | The key handle is malformed, or `key_snapshot/1` failed or returned an invalid key or snapshot, or the version lacks the requested purpose. | Rate = handle wiring or custody-endpoint health. |
| `:invalid_role_attestation` | A grant or budget signer refused an invalid attestation. `V3.sign_attested_grant/3` also reports this class for a missing attestation, and `V3.sign_grant/3` reports it for any `:role_attestation` option. | Check attestation supply, trusted attestor settings and the issuer key binding. |
| `:signing_failed` | The bytes failed purpose classification, `sign/3` failed or returned a malformed signature, or the signature failed verification against the snapshot key. | Rate = **custody misconfiguration**: the highest-priority signal this surface offers; a sustained nonzero rate means the handle is signing with the wrong key or failing outright. |
| `:producer_error` | The protocol's producer or assembler rejected the signing input (bounds, field constraints). | Rate = caller input quality against the protocol contract. |

The stop event reports `{:producer_error, :invalid}` as class `:producer_error` and a
wrong-key failure as `:signing_failed`. The same event shape covers every object.

## Metadata boundaries

The emitters validate metadata against the event shapes above. Keep key IDs, thumbprints,
message bytes, report content, options and error values out of the event stream.
Downstream log and metric sinks can store the fields you send.

## Stability

The event names, the measurement keys, the two metadata keys, and the
values of `BoundedAuthorityReportAdapter.Telemetry.objects/0` and
`BoundedAuthorityReportAdapter.Telemetry.classes/0` are part of the
[stability contract](../../how-to/upgrading.md#stability-contract).

Adding a metadata key or renaming or removing an event, object or class, needs a major release. A minor release
may add an object (with a new signing entry point) or a class (with a new error),
announced in the CHANGELOG, so write handlers that accept atoms they do not know.

Attach a handler to the events. To exercise it in a test, call a signing entry point or
`:telemetry.execute/3` with the documented event name, measurements and metadata.

Use the telemetry stream for operations and signed objects for audit evidence. Any
code in the VM can emit the same event names.

## Attaching a handler

Attach once at boot, for example in your application's `start/2`. This handler logs each
signing call's object kind, result class and duration:

```elixir
defmodule MyApp.SignTelemetry do
  require Logger

  @events [
    [:bounded_authority_report_adapter, :sign, :start],
    [:bounded_authority_report_adapter, :sign, :stop]
  ]

  def attach do
    :telemetry.attach_many("my-app-sign-telemetry", @events, &__MODULE__.handle_event/4, nil)
  end

  def handle_event([_, :sign, :start], _measurements, _metadata, _config), do: :ok

  def handle_event([_, :sign, :stop], %{duration: duration}, metadata, _config) do
    microseconds = System.convert_time_unit(duration, :native, :microsecond)
    Logger.info(
      "signed #{metadata.object}: #{metadata.result_class} in #{microseconds} microseconds"
    )
  end
end

MyApp.SignTelemetry.attach()
#=> :ok
```

Keep handlers total: see [If your handler raises](#if-your-handler-raises).

A metrics reporter can summarize the stop event's `duration` in milliseconds and tag only
`object` and `result_class`. The reporter belongs to the host and is a separate dependency.
Detach the demonstration handler when the session ends:

```elixir
:telemetry.detach("my-app-sign-telemetry")
#=> :ok
```

## Host observability

The package emits signing start/stop events only. It emits no authorization, revocation,
replay-store, HTTP, queue, execution or durable audit events. Measure those at the host's
admission and execution boundaries, including policy refusals, revocation freshness, replay
conflicts, uncertain commits and recovery outcomes. Keep credentials and signed content out
of logs and metric labels. Measure custody timeouts in the handle, which owns its deadline.

## Why no spans

The adapter does not use `:telemetry.span/3`. Span contexts and exception reasons carry
values, such as messages, stack traces and caller terms. The two events give the same timing
without them. For the same reason the emitters never pass the signer's error term into
telemetry.

## Telemetry never outranks the signature

Each signing entry point returns the signer's result unchanged. A failure
inside an emission is contained. Exceptions in the signing function propagate.

A crashing signer leaves an unpaired `:start`. Use the difference between the start
and stop counters to monitor crashes.

## If your handler raises

`:telemetry.execute/3` catches a handler exception, detaches the handler permanently,
emits `[:telemetry, :handler, :failure]` and logs the exception.

A detached handler misses subsequent signing events, including custody failures. Monitor
the handler failure event and keep formatting or logging errors out of your handlers.

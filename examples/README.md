# Examples

Try these examples to sign and verify a request over HTTP or in Livebook. The
[Livebook walkthroughs](../documentation/tutorials/notebooks.md) install the exact
released package and use demonstration keys. See [Contributing](../CONTRIBUTING.md#qualification)
for how CI runs the notebooks and the example app.

The [edge_agent application](edge_agent/README.md) signs, sends and verifies requests over
real HTTP using Bandit, Plug and Req. Its test suite runs the transport demonstration and
the guide's host admission handoff with real policy and local replay storage. Production
hosts supply their own durable admission, live revocation and execution recovery.

The [action approval example](../documentation/how-to/framework-integration.md#12-sign-and-verify-an-action-approval)
signs an exact prepared request and verifies it against independent host inputs. The
documentation sample gate runs the example and checks that changing the resource set is refused.

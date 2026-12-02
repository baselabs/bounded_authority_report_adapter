# Livebook walkthroughs

Use these notebooks to try the adapter's signing surfaces with real demonstration keys.
Each notebook runs independently and checks accepted and refused inputs. Open its
`.livemd` file in [Livebook](https://livebook.dev) and choose **Run all**. Check the
[toolchain requirements](../topics/reference/compatibility.md) before starting.

- [Holder request](notebooks/holder-request.livemd)
- [Issuer grants and selectors](notebooks/issuer-grants.livemd)
- [ES256 custody](notebooks/es256-custody.livemd)
- [Anchors and rotation](notebooks/anchors-and-rotation.livemd)
- [Content assertions](notebooks/content-assertions.livemd)
- [Local-loopback listener](notebooks/local-loopback.livemd)
- [Production preflight and host admission](notebooks/production-preflight.livemd)

The [HTTP example app](https://github.com/baselabs/bounded_authority_report_adapter/tree/master/examples/edge_agent)
runs the request-signing and verification loop over a real connection.

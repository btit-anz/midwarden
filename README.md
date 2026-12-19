# midWarden

**Did the agent actually lose access?**

A change in identity governance records what should happen. An application may still accept an earlier session, a different grant or a cached credential. midWarden is an open-source project for comparing those decisions with what target systems actually enforce.

## Shared-service milestone

Follow a service account or AI agent from a recorded withdrawal in midPoint to evidence at a target. Show the resource, action, time, observation and any gaps. The engineering pilot pairs disposable midPoint and OpenBao instances on a private loopback network.

| Observation | What the operator should see |
| --- | --- |
| A previously allowed action succeeds after the deadline | Access remained at the time of the observation |
| The action is denied and a matched control still works | Withdrawal confirmed for that tested path and time |
| The target is unreachable, evidence is stale or the control fails | Inconclusive, with the missing evidence listed |

See the [worked example](docs/withdrawal.md). A single test cannot prove that every route to a resource is closed.

## Project status

This branch contains a [Rattle verifier and repeatable engineering pilot](docs/rattle-pilot.md). The Rattle source makes the evidence decisions. The test harness starts disposable services, supplies typed facts and checks the results. Read the [scope and limits](docs/pilot.md) before interpreting a result.

Research build for synthetic tests only. Native Rattle proof verification is a separate gate from the Rust compatibility tests. No production release is offered.

- [Community project](https://midwarden.org)
- [BTIT commercial support and enquiries](https://midwarden.ai)
- [Contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)

## Licence

[Apache License 2.0](LICENSE). Maintained by BTIT Consulting Limited. midWarden is an independent project.

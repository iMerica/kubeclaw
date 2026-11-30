# Wave 12: Bind OCE to the production Agent Substrate execution path

## Intent

Connect OCE to the existing Agent Substrate production backend without weakening gVisor, policy, credentials, persistence or lifecycle guarantees.

## Phases

- [W12-P01 Choose the OCE production integration seam](W12-P01-choose-the-oce-production-integration-seam.md)
- [W12-P02 Implement OCE to Agent Substrate execution adapter](W12-P02-implement-oce-to-agent-substrate-execution-adapter.md)
- [W12-P03 Preserve gVisor and sandbox boundary semantics](W12-P03-preserve-gvisor-and-sandbox-boundary-semantics.md)
- [W12-P04 Bind OCE identity to network and credential policy](W12-P04-bind-oce-identity-to-network-and-credential-policy.md)
- [W12-P05 Production persistence, snapshot and revision convergence](W12-P05-production-persistence-snapshot-and-revision-convergence.md)
- [W12-P06 Production OCE plus Substrate security and lifecycle gate](W12-P06-production-oce-plus-substrate-security-and-lifecycle-gate.md)

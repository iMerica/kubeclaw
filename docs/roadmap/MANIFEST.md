# Roadmap manifest

Baseline: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`

## Wave 0: Prove the architecture

- `W0-P01` Baseline demolition audit
- `W0-P02` Docker Sandbox OpenClaw spike
- `W0-P03` Docker policy and credential mediation spike
- `W0-P04` Agent Substrate OpenClaw spike
- `W0-P05` gVisor compatibility spike
- `W0-P06` kagent BYO and A2A fit spike
- `W0-P07` Persistence and snapshot semantics spike
- `W0-P08` Browser isolation spike
- `W0-P09` Model gateway bake-off
- `W0-P10` Production egress enforcement bake-off
- `W0-P11` Cross-backend policy parity prototype
- `W0-P12` Architecture decision gate

## Wave 1: Freeze the KubeClaw contract

- `W1-P01` OpenClaw CRD and API conventions
- `W1-P02` Backend-neutral normalized intent model
- `W1-P03` Runtime target and isolation schema
- `W1-P04` Portable network policy schema
- `W1-P05` Credential intent schema
- `W1-P06` Model governance schema
- `W1-P07` Persistence and tools schema
- `W1-P08` Status and conditions contract
- `W1-P09` Configuration file and CLI serialization contract
- `W1-P10` Public abstraction leak review

## Wave 2: Build shared control plane and compiler

- `W2-P01` Controller and package scaffolding
- `W2-P02` Backend interfaces and registry
- `W2-P03` Intent compiler
- `W2-P04` Capability negotiation and fail-closed validation
- `W2-P05` Generated resource ownership and cleanup
- `W2-P06` OpenClaw configuration renderer
- `W2-P07` Shared backend conformance harness
- `W2-P08` Shared control-plane integration gate

## Wave 3: Implement local Docker Sandbox backend

- `W3-P01` Docker Sandbox RuntimeBackend
- `W3-P02` Local workspace and persistence backend
- `W3-P03` Docker network policy backend
- `W3-P04` Docker credential backend
- `W3-P05` Local OpenClaw launcher and tools
- `W3-P06` Local status and doctor probes
- `W3-P07` Local backend end-to-end gate

## Wave 4: Implement production Kubernetes backend

- `W4-P01` Production prerequisites and substrate bootstrap module
- `W4-P02` Agent Substrate RuntimeBackend
- `W4-P03` kagent adapter if selected
- `W4-P04` Production storage and snapshot integration
- `W4-P05` Production browser backend
- `W4-P06` Production network policy backend
- `W4-P07` Production credential backend
- `W4-P08` Production model gateway backend
- `W4-P09` Production OpenTelemetry backend
- `W4-P10` Production backend end-to-end gate

## Wave 5: Unify policy and security semantics

- `W5-P01` Portable policy engine
- `W5-P02` Egress policy UX and commands
- `W5-P03` Model governance policy
- `W5-P04` Credential policy and least privilege
- `W5-P05` Audit event model
- `W5-P06` Cross-backend negative security suite
- `W5-P07` Policy parity gate

## Wave 6: Build the product UX and local-to-production promotion flow

- `W6-P01` Reshape CLI command surface
- `W6-P02` Implement kubeclaw dev
- `W6-P03` Implement kubeclaw deploy
- `W6-P04` Model and credential CLI
- `W6-P05` Status, doctor and logs redesign
- `W6-P06` Local-to-production dry-run and diff
- `W6-P07` Delete obsolete Helm-first UX
- `W6-P08` UX acceptance gate

## Wave 7: Rebuild installer, release and lifecycle

- `W7-P01` Minimal verified web bootstrapper
- `W7-P02` Production preflight and capability detection
- `W7-P03` Pinned dependency installer
- `W7-P04` Secure secret/bootstrap flow
- `W7-P05` Release signing, SBOM and immutable artifacts
- `W7-P06` Upgrade and rollback orchestration
- `W7-P07` Uninstall and data-retention semantics
- `W7-P08` Fresh-cluster curl-to-bash acceptance gate

## Wave 8: Prove scale, resilience and security

- `W8-P01` CI matrix for local and production conformance
- `W8-P02` Session scale benchmark
- `W8-P03` Suspend/resume and lifecycle storm
- `W8-P04` Failure injection suite
- `W8-P05` Upgrade under load
- `W8-P06` Supply-chain and privilege regression suite
- `W8-P07` Independent security review
- `W8-P08` Scale and resilience publication gate

## Wave 9: Tell the new story and ship the reference architecture

- `W9-P01` Rewrite VISION and README
- `W9-P02` Architecture and abstraction docs
- `W9-P03` Security and threat-model docs
- `W9-P04` Policy cookbook and operator docs
- `W9-P05` Canonical demo and recording script
- `W9-P06` Compatibility and operations docs
- `W9-P07` Upstream contribution map
- `W9-P08` Release candidate final definition-of-done gate

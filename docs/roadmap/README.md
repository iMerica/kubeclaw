# KubeClaw coding-agent execution bundle

This directory is the implementation plan for the KubeClaw overhaul.

Baseline repository:

```text
https://github.com/iMerica/kubeclaw
commit 3a6e417106b83ae4861f093bfdab6f9acd1203b7
```

## Start here

The primary coding agent should read:

1. `OVERVIEW.md`
2. `AGENTS.md`
3. `ORCHESTRATOR.md`
4. `SOURCES.md`
5. `MANIFEST.md`
6. Wave 0 phase files

Then execute the roadmap wave by wave.

## Intended product

```text
Local:
Docker Sandbox microVM

Production:
Kubernetes + Agent Substrate + gVisor

Same KubeClaw policy and configuration model.
```

The production composition is intentionally subject to Wave 0 executable proof.
kagent and other upstream projects are selected only if their evidence gate passes.

## Bundle contents

- `OVERVIEW.md`: architecture, invariants, threat model, deletion plan and final DoD.
- `ORCHESTRATOR.md`: direct prompt/instructions for the primary coding agent.
- `AGENTS.md`: global rules for all delegated subagents.
- `COMPATIBILITY.md`: exact-version matrix to be filled by Wave 0.
- `DECISIONS.md`: ADR log.
- `SOURCES.md`: repository and upstream research sources.
- `MANIFEST.md`: all phases.
- `wave-00` through `wave-09`: self-contained phase files.

Total phase files: 86.

Every phase:

- reads `OVERVIEW.md` first,
- has YAML front matter,
- declares dependencies,
- declares parallel group,
- assigns an economical or reasoning agent tier,
- declares file ownership,
- declares acceptance criteria,
- declares verification commands,
- defines rollback and handoff behavior.

## Important

This is a plan, not implementation.

No current user compatibility is assumed.

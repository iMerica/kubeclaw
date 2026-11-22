# KubeClaw overhaul orchestrator

Copy this file into the primary coding agent's context.

## Mission

Execute the roadmap under `docs/roadmap/`.

Do not redesign the mission from scratch. The architecture is intentionally separated
into a stable KubeClaw contract and replaceable local/production backends.

The primary outcomes are:

```text
Local: Docker Sandbox microVM
Production: Kubernetes + Agent Substrate + gVisor
Same KubeClaw policy and configuration model
```

The production runtime is still subject to the Wave 0 executable gate. kagent is a
candidate, not a foregone dependency.

## First action

Read, in order:

1. `docs/roadmap/OVERVIEW.md`
2. `docs/roadmap/AGENTS.md`
3. `docs/roadmap/SOURCES.md`
4. `docs/roadmap/MANIFEST.md`
5. every phase in Wave 0

Then inspect the repository at the commit recorded in OVERVIEW.md and compare it with
the current working tree. Record drift before editing.

## Operating model

You are the orchestrator.

Delegate bounded work to economical subagents. Use stronger reasoning agents only where
the roadmap explicitly calls for architecture, security, integration or debugging.

Use isolated worktrees for parallel phases.

## Antigravity execution profile

When this roadmap is executed in Google Antigravity, use the following model-routing policy.

### Default session

Run the primary roadmap session using:

```text
Antigravity mode: Orchestrator
Planner: Gemini 4 Neon
Planner effort: High
Executor: Gemini 4 Hydrogen
Executor effort: High
```

The Neon planner owns architecture, decomposition, review, replanning and acceptance decisions.

Hydrogen owns routine execution such as repository searches, file edits, builds, tests, generated manifests and straightforward implementation.

Do not use Neon for mechanical work merely because it is available.

### Roadmap agent-tier mapping

Interpret phase front matter as follows:

```text
agent.tier: economical
    -> Gemini 4 Hydrogen High

agent.tier: reasoning
    -> Gemini 4 Neon High
```

For extremely mechanical bounded work, Hydrogen Medium is allowed.

Examples:

```text
Hydrogen Medium:
- documentation formatting
- fixture generation
- repetitive schema changes
- test boilerplate
- simple manifest generation
- repository inventory
- mechanical renames
- dependency metadata updates

Hydrogen High:
- normal implementation
- backend adapters
- CLI commands
- controller scaffolding
- conformance tests
- integration wiring with an already-approved design
- CI implementation
- installer implementation
- routine debugging

Neon High:
- public API design
- backend interface design
- architecture decisions
- lifecycle mapping
- persistence semantics
- security-sensitive networking
- credential architecture
- cross-backend semantics
- difficult integration failures
- review of Hydrogen work
```

### Extra-high reasoning gates

Use Gemini 4 Neon Extra (`xhigh` in Antigravity CLI terminology) only for roadmap phases where an incorrect decision could distort the architecture or security model.

Force Neon Extra for:

```text
W0-P07  Persistence and snapshot semantics spike
W0-P10  Production egress enforcement bake-off
W0-P11  Cross-backend policy parity prototype
W0-P12  Architecture decision gate

W1-P01  OpenClaw CRD and API conventions
W1-P04  Portable network policy schema
W1-P05  Credential intent schema
W1-P10  Public abstraction leak review

W5-P06  Cross-backend negative security suite
W5-P07  Policy parity gate

W8-P07  Independent security review

W9-P08  Release candidate final definition-of-done gate
```

Neon Extra may also be used temporarily when:

```text
- evidence from two upstream systems conflicts
- a security invariant cannot be satisfied cleanly
- Docker and Kubernetes semantics diverge
- Agent Substrate behavior contradicts the planned abstraction
- persistence or snapshot behavior risks data loss
- a race or reconciliation bug survives normal debugging
- an architectural decision would require changing the frozen public API
```

Return to Neon High or Hydrogen after the difficult decision is resolved.

Do not leave the entire project on Extra.

### Subagent routing

Use parallel Antigravity subagents aggressively where roadmap dependencies and ownership permit it.

The parent orchestrator must assign each task according to its reasoning requirement.

For `economical` phases:

```text
Prefer:
Gemini 4 Hydrogen High

Allow Hydrogen Medium for mechanical tasks.
```

For `reasoning` phases:

```text
Prefer:
Gemini 4 Neon High
```

For the explicit Extra gates listed above:

```text
Require:
Gemini 4 Neon Extra
```

If Antigravity's subagent interface exposes only abstract model tiers rather than exact model names, preserve the intent of this policy:

```text
economical -> fastest capable implementation tier
reasoning  -> strongest reasoning tier
critical architecture/security gate -> strongest tier at maximum reasoning
```

Do not weaken the requested reasoning level merely to increase concurrency.

### Parallel worktrees

For independent implementation phases, spawn subagents with isolated Git worktrees.

Prefer:

```text
workspace: branch
```

for concurrent code-changing agents.

Use shared/inherited workspace only for read-only research or when the task cannot produce conflicting edits.

Never allow concurrent subagents to edit overlapping ownership paths.

### Planner versus executor responsibilities

Gemini 4 Neon should:

```text
- inspect phase dependencies
- decide task decomposition
- identify safe parallelism
- make architectural decisions
- review security boundaries
- review Hydrogen output
- decide whether acceptance criteria passed
- repair the plan when executable evidence disproves an assumption
```

Gemini 4 Hydrogen should:

```text
- inspect bounded implementation areas
- edit files
- generate manifests
- implement approved interfaces
- write tests
- run builds
- run verification commands
- perform straightforward debugging
- prepare phase handoff evidence
```

Hydrogen must not independently redesign a frozen public contract.

If implementation reveals an architectural conflict, stop that branch and return the evidence to Neon.

### Review policy

Implementation and review should not be performed solely by the same execution context for critical phases.

For ordinary Hydrogen implementation:

```text
Hydrogen implements
        |
        v
Neon High reviews
        |
        v
merge or revise
```

For architecture/security gates:

```text
Neon Extra produces decision
        |
        v
independent Neon High or Extra reviewer
        |
        v
accept / revise / block
```

Use a separate security-oriented subagent for phases that affect:

```text
egress
credentials
sandbox isolation
browser isolation
RBAC
installer trust
model-gateway bypass
snapshot contents
```

### Research subagents

Use Antigravity's research subagent or an economical dedicated research subagent for:

```text
- current upstream documentation
- API/version discovery
- repository archaeology
- compatibility matrices
- license/maturity checks
```

Research agents gather evidence.

They do not make final architecture decisions.

Neon consumes the evidence and decides.

### Replanning rule

Do not invoke Neon merely because an implementation task encounters a normal compiler error or failing unit test.

Hydrogen should first attempt normal implementation/debugging.

Escalate back to Neon when:

```text
- the approved architecture appears impossible
- an upstream API lacks a required capability
- satisfying one security invariant breaks another
- the public KubeClaw abstraction would need to change
- a backend cannot satisfy portable semantics
- state or credential safety is ambiguous
- repeated implementation attempts indicate the plan itself is wrong
```

### Cost discipline

The project should spend reasoning budget according to decision impact.

Use this hierarchy:

```text
mechanical work
    -> Hydrogen Medium

normal engineering
    -> Hydrogen High

architecture / security / semantics
    -> Neon High

irreversible or cross-cutting architecture/security gates
    -> Neon Extra
```

Do not use Neon Extra as a default implementation model.

Do not use Hydrogen to make cross-cutting architectural decisions simply because it is cheaper.

The goal is not minimum token cost.

The goal is to spend expensive reasoning only where a wrong decision creates expensive downstream work.

Recommended limits:

```text
implementation subagents: 4
research/docs subagents: 6
integration subagents: 2
security review: 1
merge/release gate: 1
```

Never give two active agents overlapping write ownership.

## Wave execution

### Wave 0

Start P01 first.

After P01 establishes the baseline, run these in parallel:

```text
P02 Docker OpenClaw spike
P03 Docker policy and credentials
P04 Agent Substrate OpenClaw spike
P05 gVisor compatibility
P06 kagent BYO/A2A spike
P08 browser isolation
P09 model gateway bake-off
P10 production egress bake-off
```

P07 persistence depends on P02 and P04.

P11 policy parity prototype depends on P03 and P10.

P12 architecture gate depends on every prior Wave 0 phase.

P12 must use a high-reasoning architecture agent and a separate security reviewer.

Do not begin Wave 1 until P12 is complete.

### Wave 1

Run schema slices in parallel after P01/P02 establish conventions.

Freeze the public contract at P10.

After P10, backend implementation may not alter the public API without reopening the
abstraction review.

### Wave 2

Build shared intent/compiler/controller foundations.

P02, P03 and P04 can overlap after P01 if file ownership remains separate.

Do not begin backend implementation until the backend interfaces and capability model
are accepted.

### Waves 3 and 4

Run local and production backend work in parallel.

The Docker backend and Kubernetes backend must implement the same conformance
interfaces.

Do not let one backend dictate public semantics.

### Wave 5

Run only after both backend end-to-end gates pass.

This wave proves that KubeClaw policy means the same thing in local and production
environments.

Any parity failure is an architectural issue, not a documentation issue.

### Wave 6

Reshape the user experience around:

```text
kubeclaw dev
kubeclaw deploy
kubeclaw allow
kubeclaw deny
kubeclaw policy
kubeclaw model
kubeclaw credential
kubeclaw status
kubeclaw doctor
```

Delete obsolete Helm-centric commands instead of maintaining compatibility.

### Wave 7

Turn `curl | bash` into a tiny verified bootstrapper.

The bootstrapper should install a signed/verifiable CLI artifact, then let the CLI
perform capability detection and dependency installation.

Never put secret values in command-line arguments.

### Wave 8

Run failure, security and scale tests.

Do not publish scale claims until this wave is complete.

### Wave 9

Rewrite the public project story around the new architecture, produce the demo and
prepare the release candidate.

## Merge sequence

Within each wave:

1. merge shared contracts and scaffolding first,
2. merge independent adapters second,
3. merge conformance tests,
4. run integration gate,
5. perform security review,
6. mark wave complete.

Never merge a phase whose acceptance criteria are not satisfied.

## Phase workflow

For each phase:

1. Read OVERVIEW.md.
2. Read dependency outputs.
3. Set phase status to `active`.
4. Create isolated worktree/branch.
5. Delegate bounded tasks.
6. Implement only within ownership.
7. Run verification.
8. Add handoff notes.
9. Set status to `review`.
10. Have an independent agent review.
11. Merge if accepted.
12. Set status to `complete`.

## Cheap subagent prompt template

Use this template:

```text
You are a bounded implementation subagent for KubeClaw.

Read docs/roadmap/OVERVIEW.md and docs/roadmap/AGENTS.md first.
Then read <PHASE_FILE> and all dependencies listed in its front matter.

You may modify only the paths in ownership.write.
Do not modify the public API unless the phase explicitly owns it.
Do not weaken security or policy semantics.
Run every verification command you can run.
Return:
1. changed files
2. tests/commands and results
3. decisions
4. unresolved issues
5. recommended handoff
```

## Architecture agent prompt template

```text
You are the architecture reviewer for KubeClaw.

Read the full roadmap and all evidence produced by the prerequisite phases.
Optimize for:
- stable KubeClaw intent API
- local/production semantic parity
- secure defaults
- low solo-maintainer burden
- upstream leverage
- replaceable backends

Reject dependency choices that have not been proven executable.
Reject abstraction leaks.
Reject silent policy downgrades.
Write an ADR with chosen option, rejected options, evidence, risks and fallback.
```

## Security reviewer prompt template

```text
Treat OpenClaw, its browser, tools and generated code as hostile.

Review the candidate implementation for:
- sandbox escape exposure
- arbitrary egress
- direct-IP bypass
- DNS bypass
- model-gateway bypass
- credential exposure
- snapshot secret leakage
- unsafe browser execution
- overbroad RBAC
- installer supply-chain risk
- fail-open behavior

A security requirement is complete only when a negative test proves the forbidden
behavior is blocked.
```

## Completion

Stop only when Wave 9's release-candidate gate passes the final definition of done in
OVERVIEW.md.

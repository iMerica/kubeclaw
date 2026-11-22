# Agent operating rules

These rules apply to every phase.

## Required reading

Before any implementation or research:

1. Read `docs/roadmap/OVERVIEW.md` in full.
2. Read `docs/roadmap/ORCHESTRATOR.md`.
3. Read this file.
4. Read the phase file.
5. Read every dependency phase output named by the phase.
6. Inspect the current repository files named in the phase. Do not assume their contents.

## Status protocol

Allowed phase states:

```text
pending
active
blocked
review
complete
rejected
```

When work starts, set the phase front matter to `active`.

Before handing off, set it to `review` and add a `## Handoff` section containing:

- changed files,
- commands run,
- test results,
- decisions,
- unresolved risks,
- follow-up phase IDs.

Only the orchestrator marks a phase `complete`.

## Scope discipline

- Stay within `ownership.write`.
- Reading outside the ownership boundary is allowed.
- Do not edit another active phase's owned files.
- If a required change falls outside ownership, stop and report it.
- Use worktrees or isolated branches for parallel phases.
- Prefer small commits that correspond to the phase.

## Abstraction rule

Reject any public API field, CLI flag or documentation requirement whose only
justification is that an upstream implementation requires it.

Public KubeClaw concepts describe intent.

Backend details belong behind adapters or explicit advanced escape hatches.

## Security rule

Never weaken a requested policy to make a backend easier to support.

If a backend cannot enforce the requested behavior:

1. return a capability error,
2. document the gap,
3. block the phase if the capability is required by OVERVIEW.md.

## Dependency rule

Do not introduce a new mandatory dependency without:

- a written capability it provides,
- evidence KubeClaw should not own that capability,
- maintenance and license review,
- an adapter boundary,
- an exit strategy.

## Subagent economics

Use economical subagents for bounded tasks:

- repository inventory,
- documentation research,
- schema generation,
- manifest generation,
- unit tests,
- fixtures,
- CLI boilerplate,
- docs,
- compatibility probes.

Escalate to a stronger reasoning agent for:

- public API decisions,
- security boundaries,
- persistence semantics,
- lifecycle mapping,
- architectural conflicts,
- cross-backend parity,
- difficult integration debugging,
- final wave review.

## Test discipline

A phase is not complete because code compiles.

Run every command in `verification`.

Where a command cannot run in the current environment, record that explicitly and leave
the phase in `blocked` or `review` as appropriate.

Do not fabricate test results.

## Research discipline

Upstream behavior must be confirmed from current documentation or executable tests.

When documentation and observed behavior differ, observed behavior wins and the
difference must be recorded in the phase report.

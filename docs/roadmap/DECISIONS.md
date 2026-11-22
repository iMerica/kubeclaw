# Decision log

Wave 0 owns this file.

Use one section per decision:

```text
## ADR-XXX Title

Status:
Date:
Phase:

Context:
Decision:
Evidence:
Alternatives rejected:
Security impact:
Maintenance impact:
Fallback:
Revisit trigger:
```

## Seed decisions

### ADR-001 Stable KubeClaw intent API

Status: accepted direction

Users express OpenClaw intent. Backend-specific resources are internal.

### ADR-002 Local Docker Sandbox backend

Status: accepted direction, executable proof required

Local development targets Docker Sandbox microVMs.

### ADR-003 Production Agent Substrate plus gVisor

Status: preferred direction, executable proof required

Production targets Kubernetes with Agent Substrate and gVisor unless Wave 0 evidence
forces a fallback.

### ADR-004 Same policy/config model across local and production

Status: accepted direction

Policy semantics may expose only the portable intersection by default. Advanced
backend-specific features require explicit escape hatches.

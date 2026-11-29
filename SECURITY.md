# Security Policy

KubeClaw treats security reports seriously. Do not open public GitHub issues for suspected vulnerabilities.

## Reporting a Vulnerability

Send reports privately:

- **Email:** `security@kubeclaw.ai`
- **Subject:** `KubeClaw security report`
- **Include:** affected version or commit, impact, reproduction steps, and any known mitigations.

If you prefer encrypted communication, mention that in the email and we will coordinate a secure channel.

## Response Targets

- **Initial response:** within 3 business days.
- **Triage:** severity assessment based on exploitability and impact.
- **Disclosure:** coordinated with the reporter, prioritizing user safety.

## Supported Scope

Security fixes are prioritized for the latest `kubeclaw.ai/v1alpha1` CLI, controller, and reference adapters (`local` Docker Sandbox and `kubernetes` Agent Substrate + gVisor). Current support levels and known security gaps are tracked in:

- [Threat Model](docs/security/THREAT_MODEL.md)
- [Egress & Policy Security](docs/security/POLICY.md)
- [Credential Mediation](docs/security/CREDENTIALS.md)
- [Compatibility Matrix](docs/roadmap/COMPATIBILITY.md)
- [Independent Security Review (W8-P07)](docs/roadmap/evidence/W8-P07-security-review.md)

When reporting, indicate whether the issue affects:

- the `kubeclaw` CLI or `internal/policy` compiler,
- the local (`sbx`) or Kubernetes (`Agent Substrate` / `gVisor` / `Agentgateway`) adapter,
- the installer (`scripts/web-install.sh`) or release verification (`release/verify.sh`),
- documentation that could lead to an insecure configuration.

For vulnerabilities in OpenClaw itself, Docker Sandboxes (`sbx`), Agent Substrate, gVisor, or Agentgateway, please also report them to the respective upstream project.

# Wave 13: Make local development use the same OCE semantics

## Intent

Keep Docker Sandbox as the local developer execution target, but drive it through the same OCE identity and revision semantics used in production.

## Phases

- [W13-P01 Define the minimal local OCE topology](W13-P01-define-the-minimal-local-oce-topology.md)
- [W13-P02 Bind OCE revisions to Docker Sandbox](W13-P02-bind-oce-revisions-to-docker-sandbox.md)
- [W13-P03 Preserve local policy and credential mediation](W13-P03-preserve-local-policy-and-credential-mediation.md)
- [W13-P04 Rework kubeclaw dev around OCE](W13-P04-rework-kubeclaw-dev-around-oce.md)
- [W13-P05 Local-to-production semantic diff with OCE](W13-P05-local-to-production-semantic-diff-with-oce.md)
- [W13-P06 Local OCE developer experience gate](W13-P06-local-oce-developer-experience-gate.md)

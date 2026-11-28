// Package ateapi is a verbatim copy of the generated Go stubs for the Agent
// Substrate control-plane API (substrate.ateapi.v1.Control).
//
// Provenance: module go.ate.dev/substrate v1.0.1 (github.com/agent-substrate/substrate),
// directory api/ateapi/v1, matching the live ate-api-server image
// ghcr.io/agent-substrate/substrate/ateapi:v1.0.1. License: Apache-2.0 (see LICENSE).
// ateapi.pb.go, ateapi_grpc.pb.go and ateapi.proto are unmodified; their
// SHA-256 digests are recorded in docs/roadmap/wave-04/W4-P06 Revision 6.
//
// The stubs are copied instead of required as a module because requiring
// go.ate.dev/substrate raises the repository go directive to 1.27 and forces
// k8s.io/* to v0.37 through minimal version selection. Go internal-package
// rules limit importers to internal/backend/kubernetes/... ; only the network
// (EgressPolicy) and substrate (Atespace, ActorTemplate, Actor) adapters use it.
// Moved byte-identical from network/internal/ateapiv1 in W4-P02 Revision 2;
// the three generated files and LICENSE keep the W4-P06 Revision 6 digests.
package ateapi

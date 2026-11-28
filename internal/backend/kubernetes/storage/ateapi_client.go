package storage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/iMerica/kubeclaw/internal/backend"
	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// DefaultAteapiCallTimeout bounds each ateapi RPC.
const DefaultAteapiCallTimeout = 30 * time.Second

// BearerTokenSource returns the per-RPC ServiceAccount bearer token (audience
// api.ate-system.svc). The token is never logged or returned in errors.
type BearerTokenSource func(ctx context.Context) (string, error)

// ActorResolver maps a workload to its Agent Substrate (atespace, actor name).
// W4-P10 wires it to the substrate backend's naming. It must fail for refs it
// does not own.
type ActorResolver func(ref backend.WorkloadRef) (atespace, actor string, err error)

// SnapshotObjectReader reads snapshot objects from the S3-compatible store.
// Implemented by S3ObjectStoreClient.
type SnapshotObjectReader interface {
	Bucket() string
	ScopePrefix() string
	ListObjects(ctx context.Context, prefix string) ([]ObjectInfo, error)
	GetObject(ctx context.Context, key string, maxBytes int64) ([]byte, error)
}

// GRPCStorageClientConfig configures GRPCStorageClient.
type GRPCStorageClientConfig struct {
	Target        string
	ServerName    string
	RootCAs       *x509.CertPool
	Token         BearerTokenSource
	ResolveActor  ActorResolver
	ObjectStore   SnapshotObjectReader
	CallTimeout   time.Duration
	MaxObjects    int
	MaxBundleSize int64
	Now           func() time.Time
	// ContextDialer overrides the transport (tests use bufconn). TLS and
	// bearer auth still apply.
	ContextDialer func(ctx context.Context, addr string) (net.Conn, error)
}

// GRPCStorageClient implements StorageClient against the live ate-api-server
// (substrate.ateapi.v1.Control) and the snapshot object store.
//
// Upstream mapping (Agent Substrate v1.0.1): volumes live on the ActorTemplate
// that the substrate backend owns, so EnsureStorage records the compiled plan
// in-process and verifies the Actor when it exists. SyncCheckpoint is
// SuspendActor(DURABILITY_MODE_SYNCHRONOUS); RevertToCheckpoint is RevertActor;
// GetSnapshotBundle reads the latest COMPLETED actor snapshot from the object
// store; PurgeSnapshots never deletes objects of a live Actor (Substrate GCs
// them on DeleteActor).
type GRPCStorageClient struct {
	conn        *grpc.ClientConn
	ctl         ateapi.ControlClient
	resolve     ActorResolver
	objects     SnapshotObjectReader
	callTimeout time.Duration
	maxObjects  int
	maxBundle   int64
	now         func() time.Time

	mu      sync.Mutex
	records map[string]StorageRecord
}

var _ StorageClient = (*GRPCStorageClient)(nil)

type bearerCreds struct{ src BearerTokenSource }

func (b bearerCreds) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	tok, err := b.src(ctx)
	if err != nil {
		return nil, errors.New("ateapi bearer token unavailable")
	}
	tok = strings.TrimSpace(tok)
	if tok == "" || strings.ContainsAny(tok, "\r\n\t ") {
		return nil, errors.New("ateapi bearer token empty or malformed")
	}
	return map[string]string{"authorization": "Bearer " + tok}, nil
}

func (bearerCreds) RequireTransportSecurity() bool { return true }

func storageUnavailable(msg string) error {
	return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeBackendUnavailable,
		msg, "configure the live storage client with TLS roots, server name, bearer token, actor resolver and object store", backend.ErrBackendUnavailable)
}

func storageViolation(msg string) error {
	return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodePolicyViolation,
		msg, "the live Agent Substrate response uses constructs KubeClaw does not model; refusing it", backend.ErrPolicyViolation)
}

// dialAteapi builds a TLS + bearer gRPC client. There is no plaintext,
// system-roots or InsecureSkipVerify path.
func dialAteapi(target, serverName string, roots *x509.CertPool, tok BearerTokenSource,
	dialer func(context.Context, string) (net.Conn, error)) (*grpc.ClientConn, error) {
	switch {
	case strings.TrimSpace(target) == "":
		return nil, storageUnavailable("ateapi target must not be empty")
	case strings.TrimSpace(serverName) == "":
		return nil, storageUnavailable("ateapi TLS server name must not be empty")
	case roots == nil:
		return nil, storageUnavailable("ateapi TLS root CAs must be set (no system-roots or insecure fallback)")
	case tok == nil:
		return nil, storageUnavailable("ateapi bearer token source must be set")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: strings.TrimSpace(serverName)}
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithPerRPCCredentials(bearerCreds{src: tok}),
	}
	if dialer != nil {
		opts = append(opts, grpc.WithContextDialer(dialer))
	}
	conn, err := grpc.NewClient(strings.TrimSpace(target), opts...)
	if err != nil {
		return nil, storageUnavailable("ateapi client construction failed")
	}
	return conn, nil
}

// NewGRPCStorageClient validates cfg and returns a lazily connecting client.
func NewGRPCStorageClient(cfg GRPCStorageClientConfig) (*GRPCStorageClient, error) {
	if cfg.ResolveActor == nil {
		return nil, storageUnavailable("storage actor resolver must be set")
	}
	if cfg.ObjectStore == nil {
		return nil, storageUnavailable("storage snapshot object store reader must be set")
	}
	conn, err := dialAteapi(cfg.Target, cfg.ServerName, cfg.RootCAs, cfg.Token, cfg.ContextDialer)
	if err != nil {
		return nil, err
	}
	c := &GRPCStorageClient{
		conn: conn, ctl: ateapi.NewControlClient(conn), resolve: cfg.ResolveActor, objects: cfg.ObjectStore,
		callTimeout: cfg.CallTimeout, maxObjects: cfg.MaxObjects, maxBundle: cfg.MaxBundleSize, now: cfg.Now,
		records: map[string]StorageRecord{},
	}
	if c.callTimeout <= 0 {
		c.callTimeout = DefaultAteapiCallTimeout
	}
	if c.maxObjects <= 0 {
		c.maxObjects = 256
	}
	if c.maxBundle <= 0 {
		c.maxBundle = DefaultMaxTotalDecompressedBundleBytes
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c, nil
}

// Close releases the connection.
func (c *GRPCStorageClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// ateapiStorageErr keeps only the gRPC code; server messages are dropped.
func ateapiStorageErr(op string, err error) error {
	code := status.Code(err)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		code = codes.DeadlineExceeded
	}
	msg := fmt.Sprintf("ateapi %s failed: grpc code %s", op, code)
	switch code {
	case codes.NotFound:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeNotFound,
			msg, "create the workload first", backend.ErrNotFound)
	case codes.InvalidArgument, codes.OutOfRange:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodePolicyViolation,
			msg, "the ate-api-server rejected the request", backend.ErrPolicyViolation)
	case codes.AlreadyExists, codes.Aborted, codes.FailedPrecondition:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeConflict,
			msg, "retry after the Actor reaches a stable state", backend.ErrConflict)
	case codes.Unauthenticated, codes.PermissionDenied, codes.Unimplemented:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeBackendUnavailable,
			msg, "check the ateapi bearer token audience and authz bootstrap owners", backend.ErrBackendUnavailable)
	default:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeTransient,
			msg, "retry once Agent Substrate control-plane connectivity is healthy", backend.ErrTransient)
	}
}

// rejectUnknownFields fails if any message at any depth carries unknown fields.
func rejectUnknownFields(m protoreflect.Message, path string) error {
	if m == nil || !m.IsValid() {
		return nil
	}
	if len(m.GetUnknown()) > 0 {
		return storageViolation(fmt.Sprintf("ateapi response carries unknown fields at %s", path))
	}
	var err error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		fp := path + "." + string(fd.Name())
		isMsg := func(k protoreflect.Kind) bool { return k == protoreflect.MessageKind || k == protoreflect.GroupKind }
		switch {
		case fd.IsList():
			if isMsg(fd.Kind()) {
				l := v.List()
				for i := 0; i < l.Len() && err == nil; i++ {
					err = rejectUnknownFields(l.Get(i).Message(), fmt.Sprintf("%s[%d]", fp, i))
				}
			}
		case fd.IsMap():
			if isMsg(fd.MapValue().Kind()) {
				v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
					err = rejectUnknownFields(mv.Message(), fmt.Sprintf("%s[%v]", fp, k.Interface()))
					return err == nil
				})
			}
		case isMsg(fd.Kind()):
			err = rejectUnknownFields(v.Message(), fp)
		}
		return err == nil
	})
	return err
}

func (c *GRPCStorageClient) actorRef(ref backend.WorkloadRef) (*ateapi.ObjectRef, error) {
	if c == nil || c.ctl == nil {
		return nil, storageUnavailable("storage ateapi client is not initialized")
	}
	if err := ref.Validate(); err != nil {
		return nil, err
	}
	as, name, err := c.resolve(ref)
	as, name = strings.TrimSpace(as), strings.TrimSpace(name)
	if err != nil || as == "" || name == "" {
		return nil, storageUnavailable("no Agent Substrate Actor resolved for workload " + ref.Key())
	}
	return &ateapi.ObjectRef{Atespace: as, Name: name}, nil
}

// checkActor validates an Actor response against the requested ref.
func checkActor(a *ateapi.Actor, want *ateapi.ObjectRef) error {
	if a == nil || a.GetMetadata() == nil || a.GetStatus() == nil {
		return storageViolation("ateapi Actor response is missing metadata or status")
	}
	if err := rejectUnknownFields(a.ProtoReflect(), "actor"); err != nil {
		return err
	}
	md := a.GetMetadata()
	if md.GetAtespace() != want.GetAtespace() || md.GetName() != want.GetName() {
		return storageViolation("ateapi Actor response does not match the requested actor")
	}
	if strings.TrimSpace(md.GetUid()) == "" {
		return storageViolation("ateapi Actor response has no uid")
	}
	return nil
}

func (c *GRPCStorageClient) getActor(ctx context.Context, ref *ateapi.ObjectRef) (*ateapi.Actor, error) {
	cctx, cancel := context.WithTimeout(ctx, c.callTimeout)
	defer cancel()
	a, err := c.ctl.GetActor(cctx, &ateapi.GetActorRequest{Actor: ref})
	if err != nil {
		return nil, ateapiStorageErr("GetActor", err)
	}
	if err := checkActor(a, ref); err != nil {
		return nil, err
	}
	return a, nil
}

// GetStorage returns the in-process record for ref.
func (c *GRPCStorageClient) GetStorage(ctx context.Context, ref backend.WorkloadRef) (StorageRecord, error) {
	if err := ctx.Err(); err != nil {
		return StorageRecord{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.records[ref.Key()]
	if !ok {
		return StorageRecord{}, backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeNotFound,
			"storage not provisioned for "+ref.Key(), "call EnsureStorage first", backend.ErrNotFound)
	}
	return rec.Clone(), nil
}

// EnsureStorage validates the compiled plan, refuses a crashed or deleting
// Actor, and records the plan. Volumes are realized by the ActorTemplate.
func (c *GRPCStorageClient) EnsureStorage(ctx context.Context, spec *CompiledStorageSpec) (StorageRecord, error) {
	if spec == nil {
		return StorageRecord{}, storageViolation("compiled storage spec must not be nil")
	}
	if err := ValidateCompiledStorageSpec(spec, nil); err != nil {
		return StorageRecord{}, err
	}
	if _, err := KubernetesWireSnapshotFidelity(spec.SnapshotPolicy.PreferredFidelity); err != nil {
		return StorageRecord{}, err
	}
	ref, err := c.actorRef(spec.Ref)
	if err != nil {
		return StorageRecord{}, err
	}
	a, err := c.getActor(ctx, ref)
	switch {
	case errors.Is(err, backend.ErrNotFound):
	case err != nil:
		return StorageRecord{}, err
	default:
		switch a.GetStatus().GetState() {
		case ateapi.ActorState_ACTOR_STATE_CRASHED, ateapi.ActorState_ACTOR_STATE_DELETING:
			return StorageRecord{}, backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeConflict,
				"Agent Substrate Actor is crashed or deleting", "revert or recreate the workload", backend.ErrConflict)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	prev, had := c.records[spec.WorkloadKey]
	rec := StorageRecord{
		Ref: spec.Ref, WorkloadKey: spec.WorkloadKey, Generation: spec.Ref.Generation,
		PersistenceEnabled: spec.PersistenceEnabled, Retention: spec.Retention, SizeBytes: spec.SizeBytes,
		DurabilityTier: spec.DurabilityTier, DegradedDurability: spec.DegradedDurability,
		ZeroSecretsVerified: spec.ZeroSecretsVerified, Volumes: append([]VolumeSpec(nil), spec.Volumes...),
		GitWorkspaceInit: spec.GitWorkspaceInit, CheckpointPolicy: spec.CheckpointPolicy,
		SnapshotPolicy: spec.SnapshotPolicy, OwnershipLabels: cloneLabels(spec.OwnershipLabels),
		Warnings: append([]string(nil), spec.Warnings...), UpdatedAt: now,
	}
	if had {
		rec.LastCheckpointAt, rec.CheckpointCount = prev.LastCheckpointAt, prev.CheckpointCount
	}
	c.records[spec.WorkloadKey] = rec
	return rec.Clone(), nil
}

func cloneLabels(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// DeleteStorage drops the record. Volume and snapshot deletion follow the
// Actor (Substrate deletes external volumes and GCs snapshots with it).
func (c *GRPCStorageClient) DeleteStorage(ctx context.Context, ref backend.WorkloadRef, retain bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.records, ref.Key())
	return nil
}

// SyncCheckpoint calls SuspendActor with DURABILITY_MODE_SYNCHRONOUS and
// requires a COMPLETED durable snapshot in the response.
func (c *GRPCStorageClient) SyncCheckpoint(ctx context.Context, ref backend.WorkloadRef, mode substrate.DurabilityMode) (CheckpointResult, error) {
	if mode != substrate.DurabilityModeSynchronous {
		return CheckpointResult{}, storageViolation("checkpoint durability mode must be DURABILITY_MODE_SYNCHRONOUS")
	}
	or, err := c.actorRef(ref)
	if err != nil {
		return CheckpointResult{}, err
	}
	cctx, cancel := context.WithTimeout(ctx, c.callTimeout)
	defer cancel()
	resp, err := c.ctl.SuspendActor(cctx, &ateapi.SuspendActorRequest{
		Actor: or, Options: &ateapi.SuspendOptions{Mode: ateapi.DurabilityMode_DURABILITY_MODE_SYNCHRONOUS},
	})
	if err != nil {
		return CheckpointResult{}, ateapiStorageErr("SuspendActor", err)
	}
	if err := rejectUnknownFields(resp.ProtoReflect(), "suspendActorResponse"); err != nil {
		return CheckpointResult{}, err
	}
	if err := checkActor(resp.GetActor(), or); err != nil {
		return CheckpointResult{}, err
	}
	snap, err := latestCompletedSnapshot(resp.GetActor())
	if err != nil {
		return CheckpointResult{}, err
	}
	fid, err := fidelityFromWire(snap.GetFidelity())
	if err != nil {
		return CheckpointResult{}, err
	}
	now := c.now()
	c.mu.Lock()
	if rec, ok := c.records[ref.Key()]; ok {
		rec.LastCheckpointAt = now
		rec.CheckpointCount++
		c.records[ref.Key()] = rec
	}
	c.mu.Unlock()
	return CheckpointResult{Ref: ref, DurabilityMode: substrate.DurabilityModeSynchronous, Fidelity: fid,
		SnapshotID: snap.GetUuid(), CompletedAt: now}, nil
}

// latestCompletedSnapshot returns the highest-generation actor-owned
// snapshot whose durable copy is COMPLETED.
func latestCompletedSnapshot(a *ateapi.Actor) (*ateapi.Snapshot, error) {
	var best *ateapi.Snapshot
	for _, s := range a.GetStatus().GetSnapshots() {
		if s.GetOwner() != ateapi.SnapshotOwner_SNAPSHOT_OWNER_ACTOR ||
			s.GetDurableSnapshot().GetState() != ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_COMPLETED {
			continue
		}
		if strings.TrimSpace(s.GetUuid()) == "" || s.GetGeneration() <= 0 {
			return nil, storageViolation("ateapi snapshot has no uuid or generation")
		}
		if best == nil || s.GetGeneration() > best.GetGeneration() {
			best = s
		}
	}
	if best == nil {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeNotFound,
			"no completed durable actor snapshot", "checkpoint the workload with DURABILITY_MODE_SYNCHRONOUS first", backend.ErrNotFound)
	}
	return best, nil
}

func fidelityFromWire(f ateapi.SnapshotFidelity) (substrate.SnapshotFidelity, error) {
	switch f {
	case ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_VOLUMES:
		return substrate.SnapshotFidelityVolumes, nil
	case ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_ROOTFS:
		return substrate.SnapshotFidelityRootFS, nil
	case ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY:
		return substrate.SnapshotFidelityMemory, nil
	default:
		return "", storageViolation(fmt.Sprintf("ateapi snapshot fidelity %d is not modelled", int32(f)))
	}
}

// RevertToCheckpoint calls RevertActor.
func (c *GRPCStorageClient) RevertToCheckpoint(ctx context.Context, ref backend.WorkloadRef) (StorageRecord, error) {
	or, err := c.actorRef(ref)
	if err != nil {
		return StorageRecord{}, err
	}
	cctx, cancel := context.WithTimeout(ctx, c.callTimeout)
	defer cancel()
	resp, err := c.ctl.RevertActor(cctx, &ateapi.RevertActorRequest{Actor: or})
	if err != nil {
		return StorageRecord{}, ateapiStorageErr("RevertActor", err)
	}
	if err := rejectUnknownFields(resp.ProtoReflect(), "revertActorResponse"); err != nil {
		return StorageRecord{}, err
	}
	if err := checkActor(resp.GetActor(), or); err != nil {
		return StorageRecord{}, err
	}
	if resp.GetActor().GetStatus().GetState() != ateapi.ActorState_ACTOR_STATE_SUSPENDED {
		return StorageRecord{}, storageViolation("ateapi RevertActor did not return a SUSPENDED Actor")
	}
	return c.GetStorage(ctx, ref)
}

// GetSnapshotBundle loads every object of the latest completed actor snapshot.
// The snapshot URI must be in the configured bucket and scope prefix.
func (c *GRPCStorageClient) GetSnapshotBundle(ctx context.Context, ref backend.WorkloadRef) (SnapshotBundle, error) {
	or, err := c.actorRef(ref)
	if err != nil {
		return SnapshotBundle{}, err
	}
	a, err := c.getActor(ctx, or)
	if err != nil {
		return SnapshotBundle{}, err
	}
	snap, err := latestCompletedSnapshot(a)
	if err != nil {
		return SnapshotBundle{}, err
	}
	fid, err := fidelityFromWire(snap.GetFidelity())
	if err != nil {
		return SnapshotBundle{}, err
	}
	prefix, err := snapshotPrefixFromURI(snap.GetDurableSnapshot().GetObject().GetSnapshotUri(), c.objects.Bucket(), c.objects.ScopePrefix(),
		a.GetMetadata().GetAtespace(), a.GetMetadata().GetName(), a.GetMetadata().GetUid())
	if err != nil {
		return SnapshotBundle{}, err
	}
	objs, err := c.objects.ListObjects(ctx, prefix)
	if err != nil {
		return SnapshotBundle{}, err
	}
	if len(objs) == 0 {
		return SnapshotBundle{}, storageViolation("completed snapshot has no objects in the object store")
	}
	if len(objs) > c.maxObjects {
		return SnapshotBundle{}, storageViolation("snapshot object count exceeds the configured bound")
	}
	bundle := SnapshotBundle{SnapshotID: snap.GetUuid(), Fidelity: fid}
	remaining := c.maxBundle
	for _, o := range objs {
		if o.Size < 0 || o.Size > remaining {
			return SnapshotBundle{}, storageViolation("snapshot objects exceed the bundle size bound")
		}
		data, err := c.objects.GetObject(ctx, o.Key, remaining)
		if err != nil {
			return SnapshotBundle{}, err
		}
		remaining -= int64(len(data))
		rel := strings.TrimPrefix(o.Key, prefix)
		if rel == "manifest.json" {
			m, err := DecodeSnapshotManifestStrict(data)
			if err != nil {
				return SnapshotBundle{}, err
			}
			bundle.Manifest = &m
		}
		bundle.Artifacts = append(bundle.Artifacts, SnapshotArtifact{Path: rel, Data: data})
	}
	return bundle, nil
}

// snapshotPrefixFromURI parses s3://bucket/key-prefix and enforces bucket, scope
// and actor binding. The key must lie strictly below
// <scope>/atespaces/<atespace>/actors/<uid>/snapshots/ (the scope "atespaces"
// segment is not repeated) so one workload can never list another's objects.
// The result always ends in "/".
func snapshotPrefixFromURI(uri, bucket, scope, atespace, name, uid string) (string, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(uri), "s3://")
	if !ok {
		return "", storageViolation("snapshot URI is not an s3:// URI")
	}
	b, key, ok := strings.Cut(rest, "/")
	if !ok || b != bucket {
		return "", storageViolation("snapshot URI bucket does not match the configured object store bucket")
	}
	key = strings.TrimSuffix(key, "/")
	if err := validateObjectKey(key); err != nil {
		return "", err
	}
	for _, part := range []string{atespace, name, uid} {
		if strings.TrimSpace(part) == "" || strings.ContainsAny(part, "/\\") || part == "." || part == ".." {
			return "", storageViolation("snapshot URI cannot be bound to the Actor identity")
		}
	}
	scope = strings.TrimSuffix(scope, "/")
	base := scope
	if base != "atespaces" && !strings.HasSuffix(base, "/atespaces") {
		if base == "" {
			base = "atespaces"
		} else {
			base += "/atespaces"
		}
	}
	actorPrefix := base + "/" + atespace + "/actors/" + uid + "/snapshots/"
	tail, ok := strings.CutPrefix(key, actorPrefix)
	if !ok || tail == "" {
		return "", storageViolation("snapshot URI is outside the Actor's snapshot prefix in the configured object store scope")
	}
	return key + "/", nil
}

// PurgeSnapshots refuses to delete snapshots of an existing Actor. When the
// Actor is gone, Substrate has already garbage-collected its snapshots.
func (c *GRPCStorageClient) PurgeSnapshots(ctx context.Context, ref backend.WorkloadRef) (int, error) {
	or, err := c.actorRef(ref)
	if err != nil {
		return 0, err
	}
	_, err = c.getActor(ctx, or)
	switch {
	case errors.Is(err, backend.ErrNotFound):
		return 0, nil
	case err != nil:
		return 0, err
	}
	return 0, backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeConflict,
		"refusing to purge snapshots of an existing Agent Substrate Actor",
		"delete the workload runtime first; Agent Substrate garbage-collects its snapshots", backend.ErrConflict)
}

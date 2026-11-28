package network

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/iMerica/kubeclaw/internal/backend"
	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// AteapiEgressPolicyName is the only name ateapi/v1 accepts for the singleton
// EgressPolicy nested under an Actor.
const AteapiEgressPolicyName = "default"

// DefaultAteapiCallTimeout bounds each ateapi RPC when the caller context has no
// earlier deadline.
const DefaultAteapiCallTimeout = 15 * time.Second

// maxAteapiListPages bounds ListActors pagination so a misbehaving server cannot
// keep the client looping.
const maxAteapiListPages = 1000

// BearerTokenSource returns the bearer token sent on every ateapi RPC. On the
// live cluster this is a projected Kubernetes ServiceAccount token with audience
// api.ate-system.svc (ate-api-server authentication.yaml jwtProviders).
type BearerTokenSource func(ctx context.Context) (string, error)

// ActorResolver maps the network backend's (atespace, policy name) key to the
// Agent Substrate Actor that owns the singleton EgressPolicy. It must be
// deterministic and must fail for keys it does not own.
type ActorResolver func(atespace, policyName string) (string, error)

// GRPCEgressPolicyClientConfig configures GRPCEgressPolicyClient.
type GRPCEgressPolicyClientConfig struct {
	// Target is the gRPC dial target, e.g. "dns:///api.ate-system.svc:443".
	Target string
	// ServerName is the TLS server name verified against the server certificate
	// (servicedns.podcert.ate.dev identity, e.g. "api.ate-system.svc").
	ServerName string
	// RootCAs trusts the servicedns.podcert.ate.dev ClusterTrustBundle. Required.
	RootCAs *x509.CertPool
	// Token supplies the per-RPC bearer token. Required.
	Token BearerTokenSource
	// ResolveActor maps (atespace, policy name) to the parent Actor. Required.
	ResolveActor ActorResolver
	// CacheTTL is the atenet-egress policy cache TTL (defaults to 10s, C-09).
	CacheTTL time.Duration
	// CallTimeout bounds each RPC (defaults to DefaultAteapiCallTimeout).
	CallTimeout time.Duration
	// Now overrides the clock (tests).
	Now func() time.Time
	// ContextDialer overrides the transport dialer (tests use bufconn). TLS and
	// bearer authentication still apply.
	ContextDialer func(ctx context.Context, addr string) (net.Conn, error)
}

// GRPCEgressPolicyClient implements EgressPolicyClient against the live Agent
// Substrate ate-api-server (substrate.ateapi.v1.Control) over TLS with bearer
// authentication. Every error fails closed; error text never includes the
// bearer token, server-provided status messages or credential URIs.
//
// Upstream mapping: one EgressPolicy named "default" per Actor. The resource
// version is the revision; update_time plus CacheTTL is the convergence
// deadline. ateapi has no labels, annotations, digest or generation on
// EgressPolicy, so those StoredEgressPolicy fields are echoed from the request
// on Put and left empty on Get.
type GRPCEgressPolicyClient struct {
	conn        *grpc.ClientConn
	ctl         ateapi.ControlClient
	resolve     ActorResolver
	cacheTTL    time.Duration
	callTimeout time.Duration
	now         func() time.Time
}

var _ EgressPolicyClient = (*GRPCEgressPolicyClient)(nil)

type bearerCreds struct{ src BearerTokenSource }

func (b bearerCreds) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	tok, err := b.src(ctx)
	if err != nil {
		return nil, errors.New("ateapi bearer token unavailable")
	}
	tok = strings.TrimSpace(tok)
	if tok == "" || strings.ContainsAny(tok, "\r\n") {
		return nil, errors.New("ateapi bearer token empty or malformed")
	}
	return map[string]string{"authorization": "Bearer " + tok}, nil
}

func (bearerCreds) RequireTransportSecurity() bool { return true }

func ateapiUnavailable(msg string) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodeBackendUnavailable,
		msg,
		"configure the ateapi client with TLS roots, server name, bearer token source and actor resolver",
		backend.ErrBackendUnavailable,
	)
}

// NewGRPCEgressPolicyClient validates cfg and creates a lazily connecting
// client. Plaintext, InsecureSkipVerify and anonymous access are not possible.
func NewGRPCEgressPolicyClient(cfg GRPCEgressPolicyClientConfig) (*GRPCEgressPolicyClient, error) {
	switch {
	case strings.TrimSpace(cfg.Target) == "":
		return nil, ateapiUnavailable("ateapi target must not be empty")
	case strings.TrimSpace(cfg.ServerName) == "":
		return nil, ateapiUnavailable("ateapi TLS server name must not be empty")
	case cfg.RootCAs == nil:
		return nil, ateapiUnavailable("ateapi TLS root CAs must be set (no system-roots or insecure fallback)")
	case cfg.Token == nil:
		return nil, ateapiUnavailable("ateapi bearer token source must be set")
	case cfg.ResolveActor == nil:
		return nil, ateapiUnavailable("ateapi actor resolver must be set")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    cfg.RootCAs,
		ServerName: strings.TrimSpace(cfg.ServerName),
	}
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithPerRPCCredentials(bearerCreds{src: cfg.Token}),
	}
	if cfg.ContextDialer != nil {
		opts = append(opts, grpc.WithContextDialer(cfg.ContextDialer))
	}
	conn, err := grpc.NewClient(strings.TrimSpace(cfg.Target), opts...)
	if err != nil {
		return nil, ateapiUnavailable("ateapi client construction failed")
	}
	c := &GRPCEgressPolicyClient{
		conn:        conn,
		ctl:         ateapi.NewControlClient(conn),
		resolve:     cfg.ResolveActor,
		cacheTTL:    cfg.CacheTTL,
		callTimeout: cfg.CallTimeout,
		now:         cfg.Now,
	}
	if c.cacheTTL <= 0 {
		c.cacheTTL = DefaultPolicyCacheTTL
	}
	if c.callTimeout <= 0 {
		c.callTimeout = DefaultAteapiCallTimeout
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c, nil
}

// Close releases the underlying connection.
func (c *GRPCEgressPolicyClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// ateapiErr maps a gRPC error to a backend error. Only the status code is kept;
// server-provided messages are dropped so nothing the server echoes (request
// fields, credential URIs) reaches logs.
func ateapiErr(op, atespace, name string, err error) error {
	code := status.Code(err)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		code = codes.DeadlineExceeded
	}
	msg := fmt.Sprintf("ateapi %s %s/%s failed: grpc code %s", op, atespace, name, code)
	switch code {
	case codes.NotFound:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodeNotFound,
			msg, "apply network policy with ApplyPolicy first", backend.ErrNotFound)
	case codes.InvalidArgument, codes.OutOfRange:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodePolicyViolation,
			msg, "the ate-api-server rejected the EgressPolicy; fix the policy", backend.ErrPolicyViolation)
	case codes.AlreadyExists, codes.Aborted, codes.FailedPrecondition:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodeConflict,
			msg, "retry after re-reading the current EgressPolicy", backend.ErrConflict)
	case codes.Unauthenticated, codes.PermissionDenied, codes.Unimplemented:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodeBackendUnavailable,
			msg, "check the ateapi bearer token audience and authz bootstrap owners", backend.ErrBackendUnavailable)
	default:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodeTransient,
			msg, "retry once Agent Substrate control-plane connectivity is healthy", backend.ErrTransient)
	}
}

func ateapiViolation(msg string) error {
	return backend.NewError(intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodePolicyViolation,
		msg, "the live ateapi EgressPolicy uses constructs KubeClaw does not model; refusing to treat it as enforced", backend.ErrPolicyViolation)
}

func (c *GRPCEgressPolicyClient) callCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.callTimeout)
}

func (c *GRPCEgressPolicyClient) actorRef(atespace, name string) (*ateapi.ObjectRef, error) {
	if c == nil || c.ctl == nil {
		return nil, ateapiUnavailable("ateapi client is not initialized")
	}
	atespace, name = strings.TrimSpace(atespace), strings.TrimSpace(name)
	if atespace == "" || name == "" {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodePolicyViolation,
			"EgressPolicy atespace and name must not be empty", "specify non-empty atespace and policy name", intent.ErrValidation)
	}
	actor, err := c.resolve(atespace, name)
	if err != nil || strings.TrimSpace(actor) == "" {
		return nil, ateapiUnavailable(fmt.Sprintf("no Agent Substrate Actor resolved for EgressPolicy %s/%s", atespace, name))
	}
	return &ateapi.ObjectRef{Atespace: atespace, Name: strings.TrimSpace(actor)}, nil
}

// PutEgressPolicy creates or replaces the Actor's EgressPolicy. Unchanged rules
// are not rewritten, so the revision and convergence deadline are preserved.
func (c *GRPCEgressPolicyClient) PutEgressPolicy(ctx context.Context, policy StoredEgressPolicy) (StoredEgressPolicy, error) {
	ref, err := c.actorRef(policy.Atespace, policy.Name)
	if err != nil {
		return StoredEgressPolicy{}, err
	}
	if err := ValidateEgressPolicy(&policy.Policy); err != nil {
		return StoredEgressPolicy{}, err
	}
	desired, err := egressPolicyToProto(policy.Policy)
	if err != nil {
		return StoredEgressPolicy{}, err
	}

	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	existing, err := c.ctl.GetActorEgressPolicy(cctx, &ateapi.GetActorEgressPolicyRequest{Actor: ref, Name: AteapiEgressPolicyName})
	var resp *ateapi.EgressPolicy
	switch {
	case status.Code(err) == codes.NotFound:
		desired.Metadata = &ateapi.ResourceMetadata{Atespace: ref.Atespace, Name: AteapiEgressPolicyName}
		resp, err = c.ctl.CreateActorEgressPolicy(cctx, &ateapi.CreateActorEgressPolicyRequest{Actor: ref, EgressPolicy: desired})
		if err != nil {
			return StoredEgressPolicy{}, ateapiErr("create egress policy", policy.Atespace, policy.Name, err)
		}
	case err != nil:
		return StoredEgressPolicy{}, ateapiErr("get egress policy", policy.Atespace, policy.Name, err)
	default:
		cur, convErr := c.fromProto(ref.Atespace, existing)
		if convErr == nil && policiesEqual(cur.Policy, policy.Policy) {
			resp = existing
			break
		}
		md := existing.GetMetadata()
		desired.Metadata = &ateapi.ResourceMetadata{
			Atespace: ref.Atespace,
			Name:     AteapiEgressPolicyName,
			Uid:      md.GetUid(),
			Version:  md.GetVersion(),
		}
		resp, err = c.ctl.UpdateActorEgressPolicy(cctx, &ateapi.UpdateActorEgressPolicyRequest{Actor: ref, EgressPolicy: desired})
		if err != nil {
			return StoredEgressPolicy{}, ateapiErr("update egress policy", policy.Atespace, policy.Name, err)
		}
	}

	stored, err := c.fromProto(ref.Atespace, resp)
	if err != nil {
		return StoredEgressPolicy{}, err
	}
	if !policiesEqual(stored.Policy, policy.Policy) {
		return StoredEgressPolicy{}, ateapiViolation(fmt.Sprintf("ateapi returned EgressPolicy %s/%s rules that differ from the request", policy.Atespace, policy.Name))
	}
	stored.Name = policy.Name
	stored.Generation = policy.Generation
	stored.Digest = policy.Digest
	stored.Labels = cloneStringMap(policy.Labels)
	stored.Annotations = cloneStringMap(policy.Annotations)
	return stored, nil
}

// GetEgressPolicy reads the Actor's EgressPolicy. Unmodelled constructs (all
// ports, actor JWT effects, empty or multi-member rules) fail closed.
func (c *GRPCEgressPolicyClient) GetEgressPolicy(ctx context.Context, atespace, name string) (StoredEgressPolicy, error) {
	ref, err := c.actorRef(atespace, name)
	if err != nil {
		return StoredEgressPolicy{}, err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	resp, err := c.ctl.GetActorEgressPolicy(cctx, &ateapi.GetActorEgressPolicyRequest{Actor: ref, Name: AteapiEgressPolicyName})
	if err != nil {
		return StoredEgressPolicy{}, ateapiErr("get egress policy", atespace, name, err)
	}
	stored, err := c.fromProto(ref.Atespace, resp)
	if err != nil {
		return StoredEgressPolicy{}, err
	}
	stored.Name = name
	return stored, nil
}

// DeleteEgressPolicy deletes the Actor's EgressPolicy; NotFound is success.
func (c *GRPCEgressPolicyClient) DeleteEgressPolicy(ctx context.Context, atespace, name string) error {
	ref, err := c.actorRef(atespace, name)
	if err != nil {
		return err
	}
	cctx, cancel := c.callCtx(ctx)
	defer cancel()
	_, err = c.ctl.DeleteActorEgressPolicy(cctx, &ateapi.DeleteActorEgressPolicyRequest{Actor: ref, Name: AteapiEgressPolicyName})
	if err == nil || status.Code(err) == codes.NotFound {
		return nil
	}
	return ateapiErr("delete egress policy", atespace, name, err)
}

// ListEgressPolicies lists the EgressPolicies of every Actor in atespace
// (ListActors, then GetActorEgressPolicy per Actor). Name is the Actor name.
// An empty atespace is rejected so a list never spans tenants.
func (c *GRPCEgressPolicyClient) ListEgressPolicies(ctx context.Context, atespace string) ([]StoredEgressPolicy, error) {
	if c == nil || c.ctl == nil {
		return nil, ateapiUnavailable("ateapi client is not initialized")
	}
	atespace = strings.TrimSpace(atespace)
	if atespace == "" {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodePolicyViolation,
			"ateapi EgressPolicy list requires an atespace", "list one atespace at a time", intent.ErrValidation)
	}
	var out []StoredEgressPolicy
	token := ""
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page >= maxAteapiListPages {
			return nil, ateapiErr("list actors", atespace, "*", status.Error(codes.ResourceExhausted, ""))
		}
		cctx, cancel := c.callCtx(ctx)
		resp, err := c.ctl.ListActors(cctx, &ateapi.ListActorsRequest{Atespace: atespace, Options: &ateapi.ListOptions{PageSize: 500, PageToken: token}})
		cancel()
		if err != nil {
			return nil, ateapiErr("list actors", atespace, "*", err)
		}
		if err := rejectUnknownFields(resp.ProtoReflect(), "ListActorsResponse"); err != nil {
			return nil, err
		}
		for _, a := range resp.GetActors() {
			actor := a.GetMetadata().GetName()
			if a.GetMetadata().GetAtespace() != atespace || actor == "" {
				return nil, ateapiViolation(fmt.Sprintf("ateapi ListActors returned an Actor outside atespace %s", atespace))
			}
			cctx, cancel := c.callCtx(ctx)
			ep, err := c.ctl.GetActorEgressPolicy(cctx, &ateapi.GetActorEgressPolicyRequest{
				Actor: &ateapi.ObjectRef{Atespace: atespace, Name: actor}, Name: AteapiEgressPolicyName,
			})
			cancel()
			if status.Code(err) == codes.NotFound {
				continue
			}
			if err != nil {
				return nil, ateapiErr("get egress policy", atespace, actor, err)
			}
			stored, err := c.fromProto(atespace, ep)
			if err != nil {
				return nil, err
			}
			stored.Name = actor
			out = append(out, stored)
		}
		token = resp.GetNextPageToken()
		if token == "" {
			break
		}
		if seen[token] {
			return nil, ateapiErr("list actors", atespace, "*", status.Error(codes.DataLoss, ""))
		}
		seen[token] = true
	}
	slices.SortFunc(out, func(a, b StoredEgressPolicy) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// IsPolicyConverged reports whether the live revision equals revision (when
// positive) and its atenet-egress cache TTL has elapsed since update_time.
func (c *GRPCEgressPolicyClient) IsPolicyConverged(ctx context.Context, atespace, name string, revision int64) (bool, error) {
	stored, err := c.GetEgressPolicy(ctx, atespace, name)
	if err != nil {
		return false, err
	}
	if revision <= 0 {
		return false, ateapiViolation(fmt.Sprintf("convergence check for EgressPolicy %s/%s requires a positive revision", atespace, name))
	}
	if stored.Revision != revision {
		return false, nil
	}
	// update_time is the server clock; require an extra skew margin locally.
	return !c.now().UTC().Before(stored.ConvergesAt.Add(AteapiClockSkewMargin)), nil
}

// AteapiClockSkewMargin is added to ConvergesAt (server update_time + cache TTL)
// before a convergence check passes, absorbing client/server clock skew.
const AteapiClockSkewMargin = 5 * time.Second

// rejectUnknownFields walks m recursively (set fields, lists, maps) and fails if
// any message at any depth carries unknown fields. Unknown fields may encode
// effects (credentials, ports) KubeClaw cannot see, so they fail closed.
func rejectUnknownFields(m protoreflect.Message, path string) error {
	if m == nil || !m.IsValid() {
		return nil
	}
	if len(m.GetUnknown()) > 0 {
		return ateapiViolation(fmt.Sprintf("ateapi response carries unknown fields at %s", path))
	}
	var err error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		fp := path + "." + string(fd.Name())
		switch {
		case fd.IsList():
			if fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind {
				l := v.List()
				for i := 0; i < l.Len() && err == nil; i++ {
					err = rejectUnknownFields(l.Get(i).Message(), fmt.Sprintf("%s[%d]", fp, i))
				}
			}
		case fd.IsMap():
			vd := fd.MapValue()
			if vd.Kind() == protoreflect.MessageKind || vd.Kind() == protoreflect.GroupKind {
				v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
					err = rejectUnknownFields(mv.Message(), fmt.Sprintf("%s[%v]", fp, k.Interface()))
					return err == nil
				})
			}
		case fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind:
			err = rejectUnknownFields(v.Message(), fp)
		}
		return err == nil
	})
	return err
}

func (c *GRPCEgressPolicyClient) fromProto(atespace string, p *ateapi.EgressPolicy) (StoredEgressPolicy, error) {
	if p == nil || p.GetMetadata() == nil {
		return StoredEgressPolicy{}, ateapiViolation("ateapi returned an EgressPolicy without metadata")
	}
	if err := rejectUnknownFields(p.ProtoReflect(), "EgressPolicy"); err != nil {
		return StoredEgressPolicy{}, err
	}
	md := p.GetMetadata()
	if md.GetAtespace() != atespace || md.GetName() != AteapiEgressPolicyName {
		return StoredEgressPolicy{}, ateapiViolation(fmt.Sprintf("ateapi returned EgressPolicy metadata that does not match atespace %s", atespace))
	}
	if md.GetVersion() <= 0 || md.GetUpdateTime() == nil || md.GetDeleteTime() != nil {
		return StoredEgressPolicy{}, ateapiViolation(fmt.Sprintf("ateapi returned EgressPolicy in atespace %s without a live version", atespace))
	}
	pol, err := egressPolicyFromProto(p)
	if err != nil {
		return StoredEgressPolicy{}, err
	}
	updated := md.GetUpdateTime().AsTime().UTC()
	return StoredEgressPolicy{
		Atespace:    atespace,
		Policy:      pol,
		Revision:    md.GetVersion(),
		UpdatedAt:   updated,
		ConvergesAt: updated.Add(c.cacheTTL),
	}, nil
}

func cloneStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func portsToProto(p *Ports) *ateapi.Ports {
	if p == nil {
		return nil
	}
	return &ateapi.Ports{Numbers: slices.Clone(p.Numbers)}
}

func portsFromProto(p *ateapi.Ports) (*Ports, error) {
	if p == nil {
		return nil, nil
	}
	if p.GetAll() != nil {
		return nil, ateapiViolation("ateapi EgressPolicy uses all-ports, which KubeClaw does not model")
	}
	return &Ports{Numbers: slices.Clone(p.GetNumbers())}, nil
}

func effectsToProto(e *HTTPRuleEffects) *ateapi.HttpRuleEffects {
	if e == nil {
		return nil
	}
	out := &ateapi.HttpRuleEffects{}
	for _, h := range e.ReplaceHeaders {
		out.ReplaceHeaders = append(out.ReplaceHeaders, &ateapi.CredentialHeader{Header: h.Header, Prefix: h.Prefix, CredentialUri: h.CredentialURI})
	}
	return out
}

func effectsFromProto(e *ateapi.HttpRuleEffects) (*HTTPRuleEffects, error) {
	if e == nil {
		return nil, nil
	}
	out := &HTTPRuleEffects{}
	for _, h := range e.GetReplaceHeaders() {
		if h.GetActorJwt() != nil {
			return nil, ateapiViolation("ateapi EgressPolicy uses actor JWT header effects, which KubeClaw does not model")
		}
		out.ReplaceHeaders = append(out.ReplaceHeaders, ReplaceHeader{Header: h.GetHeader(), Prefix: h.GetPrefix(), CredentialURI: h.GetCredentialUri()})
	}
	return out, nil
}

func egressPolicyToProto(p EgressPolicy) (*ateapi.EgressPolicy, error) {
	out := &ateapi.EgressPolicy{}
	for i, r := range p.Rules {
		pr := &ateapi.EgressRule{}
		n := 0
		if r.HTTP != nil {
			n++
			pr.Http = &ateapi.HttpRule{Hostnames: slices.Clone(r.HTTP.Hostnames), Ports: portsToProto(r.HTTP.Ports), Effects: effectsToProto(r.HTTP.Effects)}
		}
		if r.HTTPS != nil {
			n++
			pr.Https = &ateapi.HttpsRule{Hostnames: slices.Clone(r.HTTPS.Hostnames), Ports: portsToProto(r.HTTPS.Ports), Effects: effectsToProto(r.HTTPS.Effects)}
		}
		if r.TLSPassthrough != nil {
			n++
			if r.TLSPassthrough.Ports == nil || len(r.TLSPassthrough.Ports.Numbers) == 0 {
				return nil, ateapiViolation(fmt.Sprintf("EgressPolicy rule %d tlsPassthrough requires explicit ports", i))
			}
			pr.TlsPassthrough = &ateapi.TlsPassthroughRule{Hostnames: slices.Clone(r.TLSPassthrough.Hostnames), Ports: portsToProto(r.TLSPassthrough.Ports)}
		}
		if n != 1 {
			return nil, ateapiViolation(fmt.Sprintf("EgressPolicy rule %d must set exactly one protocol", i))
		}
		out.Rules = append(out.Rules, pr)
	}
	return out, nil
}

func egressPolicyFromProto(p *ateapi.EgressPolicy) (EgressPolicy, error) {
	out := EgressPolicy{}
	for i, r := range p.GetRules() {
		var er EgressRule
		n := 0
		if h := r.GetHttp(); h != nil {
			n++
			ports, err := portsFromProto(h.GetPorts())
			if err != nil {
				return EgressPolicy{}, err
			}
			eff, err := effectsFromProto(h.GetEffects())
			if err != nil {
				return EgressPolicy{}, err
			}
			er.HTTP = &HTTPRule{Hostnames: slices.Clone(h.GetHostnames()), Ports: ports, Effects: eff}
		}
		if h := r.GetHttps(); h != nil {
			n++
			ports, err := portsFromProto(h.GetPorts())
			if err != nil {
				return EgressPolicy{}, err
			}
			eff, err := effectsFromProto(h.GetEffects())
			if err != nil {
				return EgressPolicy{}, err
			}
			er.HTTPS = &HTTPSRule{Hostnames: slices.Clone(h.GetHostnames()), Ports: ports, Effects: eff}
		}
		if t := r.GetTlsPassthrough(); t != nil {
			n++
			ports, err := portsFromProto(t.GetPorts())
			if err != nil {
				return EgressPolicy{}, err
			}
			er.TLSPassthrough = &TLSPassthroughRule{Hostnames: slices.Clone(t.GetHostnames()), Ports: ports}
		}
		if n != 1 {
			return EgressPolicy{}, ateapiViolation(fmt.Sprintf("ateapi EgressPolicy rule %d sets %d protocols (want exactly 1)", i, n))
		}
		if len(r.ProtoReflect().GetUnknown()) > 0 {
			return EgressPolicy{}, ateapiViolation(fmt.Sprintf("ateapi EgressPolicy rule %d carries unknown fields", i))
		}
		out.Rules = append(out.Rules, er)
	}
	return out, nil
}

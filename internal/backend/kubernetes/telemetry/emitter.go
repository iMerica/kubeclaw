package telemetry

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// SignalKind classifies emitted OTLP-normalized telemetry records.
type SignalKind string

const (
	SignalSpan   SignalKind = "span"
	SignalMetric SignalKind = "metric"
	SignalEvent  SignalKind = "event"
)

// AuditEventType classifies core security and operational audit categories.
type AuditEventType string

const (
	AuditPolicyDecision      AuditEventType = "policy_decision"
	AuditCredentialMediation AuditEventType = "credential_mediation"
	AuditGatewayRejection    AuditEventType = "gateway_rejection"
	AuditSandboxVerification AuditEventType = "sandbox_verification"
	AuditPreflightFailure    AuditEventType = "preflight_failure"
	AuditRuntimeState        AuditEventType = "runtime_state"
)

// TelemetryRecord is a normalized OpenTelemetry signal (span, metric, or audit event)
// carrying stable openclaw.* and gen_ai.* attributes with guaranteed secret redaction.
type TelemetryRecord struct {
	Kind       SignalKind
	EventType  AuditEventType
	Name       string
	Timestamp  time.Time
	MetricVal  float64
	MetricUnit string
	Severity   string
	Body       string
	Attributes map[string]string
}

// Sink receives sanitized TelemetryRecords for export or in-memory verification.
type Sink interface {
	Emit(ctx context.Context, rec TelemetryRecord) error
}

// NoopSink drops all records after Emitter sanitization.
type NoopSink struct{}

// Emit satisfies Sink as a no-op.
func (NoopSink) Emit(context.Context, TelemetryRecord) error { return nil }

// MemorySink is a thread-safe in-memory Sink for unit and negative redaction tests.
type MemorySink struct {
	mu      sync.RWMutex
	records []TelemetryRecord
}

// NewMemorySink constructs an empty MemorySink.
func NewMemorySink() *MemorySink {
	return &MemorySink{}
}

// Emit stores a deep copy of rec.
func (m *MemorySink) Emit(ctx context.Context, rec TelemetryRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cp := rec
	cp.Attributes = maps.Clone(rec.Attributes)
	m.mu.Lock()
	m.records = append(m.records, cp)
	m.mu.Unlock()
	return nil
}

// Records returns a defensive copy of all recorded TelemetryRecords.
func (m *MemorySink) Records() []TelemetryRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]TelemetryRecord, len(m.records))
	for i, r := range m.records {
		cp := r
		cp.Attributes = maps.Clone(r.Attributes)
		out[i] = cp
	}
	return out
}

// ByKind returns all recorded TelemetryRecords matching kind.
func (m *MemorySink) ByKind(kind SignalKind) []TelemetryRecord {
	all := m.Records()
	var out []TelemetryRecord
	for _, r := range all {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

// Reset clears all recorded records.
func (m *MemorySink) Reset() {
	m.mu.Lock()
	m.records = nil
	m.mu.Unlock()
}

// Emitter emits normalized OTLP spans, metrics, and audit events for an OpenClaw
// workload while guaranteeing that secret values and placeholders are never emitted.
type Emitter struct {
	ref           backend.WorkloadRef
	sink          Sink
	extraCanaries []string
	now           func() time.Time
}

// NewEmitter constructs a Telemetry Emitter bound to ref and sink.
func NewEmitter(ref backend.WorkloadRef, sink Sink, extraCanaries ...string) *Emitter {
	if sink == nil {
		sink = NoopSink{}
	}
	return &Emitter{
		ref:           ref,
		sink:          sink,
		extraCanaries: slices.Clone(extraCanaries),
		now:           func() time.Time { return time.Now().UTC() },
	}
}

// EmitPolicyDecision records an allow/deny egress or policy evaluation across
// event, metric, and span signals.
func (e *Emitter) EmitPolicyDecision(
	ctx context.Context,
	decision string,
	host string,
	port int32,
	protocol string,
	rule string,
	reason string,
	extraAttrs ...map[string]string,
) error {
	normDecision := PolicyDecisionDeny
	if strings.EqualFold(strings.TrimSpace(decision), PolicyDecisionAllow) {
		normDecision = PolicyDecisionAllow
	}
	severity := "INFO"
	if normDecision == PolicyDecisionDeny {
		severity = "WARN"
	}

	attrs := e.baseAttrs(extraAttrs...)
	attrs[AttrPolicyDecision] = normDecision
	if host != "" {
		attrs[AttrPolicyHost] = host
	}
	if port > 0 {
		attrs[AttrPolicyPort] = strconv.FormatInt(int64(port), 10)
	}
	if protocol != "" {
		attrs[AttrPolicyProtocol] = protocol
	}
	if rule != "" {
		attrs[AttrPolicyRule] = rule
	}
	if reason != "" {
		attrs[AttrPolicyReason] = reason
	}

	return e.emitBundle(ctx, AuditPolicyDecision, SpanPolicyEvaluate, EventPolicyDecision, MetricPolicyDecisionsTotal, severity,
		fmt.Sprintf("policy decision=%s host=%s port=%d protocol=%s", normDecision, host, port, protocol), attrs)
}

// EmitCredentialMediation records a credential mediation attempt without ever accepting
// or emitting secret material or placeholder tokens.
func (e *Emitter) EmitCredentialMediation(
	ctx context.Context,
	credName string,
	exposeMode string,
	outcome string,
	host string,
	extraAttrs ...map[string]string,
) error {
	severity := "INFO"
	if lo := strings.ToLower(outcome); lo != "mediated" && lo != "allowed" && lo != "allow" && lo != "success" {
		// Anything other than an explicit success outcome is surfaced as a warning.
		severity = "WARN"
	}

	attrs := e.baseAttrs(extraAttrs...)
	if credName != "" {
		attrs[AttrCredentialName] = credName
	}
	if exposeMode != "" {
		attrs[AttrCredentialExposeMode] = exposeMode
	}
	if outcome != "" {
		attrs[AttrCredentialOutcome] = outcome
	}
	if host != "" {
		attrs[AttrCredentialHost] = host
	}

	return e.emitBundle(ctx, AuditCredentialMediation, SpanCredentialMediate, EventCredentialMediated, MetricCredentialMediationsTotal, severity,
		fmt.Sprintf("credential mediation name=%s mode=%s outcome=%s", credName, exposeMode, outcome), attrs)
}

// EmitGatewayRejection records Model Gateway governance rejections (401/403/429) with
// gen_ai.* semantic conventions and HTTP status attributes.
func (e *Emitter) EmitGatewayRejection(
	ctx context.Context,
	statusCode int,
	provider string,
	model string,
	operation string,
	reason string,
	extraAttrs ...map[string]string,
) error {
	eventName := EventGatewayRejected
	errorType := fmt.Sprintf("http_%d", statusCode)
	switch statusCode {
	case 401:
		eventName = EventGatewayAuthRejected401
		errorType = "authentication_error"
	case 403:
		eventName = EventGatewayModelDenied403
		errorType = "model_not_allowed"
	case 429:
		eventName = EventGatewayRateLimited429
		errorType = "rate_limit_exceeded"
	}
	if operation == "" {
		operation = "chat"
	}

	attrs := e.baseAttrs(extraAttrs...)
	attrs[AttrHTTPStatusCode] = strconv.Itoa(statusCode)
	attrs[AttrErrorType] = errorType
	attrs[AttrGenAIOperationName] = operation
	if provider != "" {
		attrs[AttrGenAISystem] = provider
	}
	if model != "" {
		attrs[AttrGenAIRequestModel] = model
	}
	if reason != "" {
		attrs[AttrPolicyReason] = reason
	}

	return e.emitBundle(ctx, AuditGatewayRejection, SpanGatewayEnforce, eventName, MetricGatewayRejectionsTotal, "WARN",
		fmt.Sprintf("model gateway rejected status=%d provider=%s model=%s", statusCode, provider, model), attrs)
}

// EmitGenAIUsage records normalized OpenTelemetry gen_ai.* inference spans and token/latency metrics.
func (e *Emitter) EmitGenAIUsage(
	ctx context.Context,
	provider string,
	reqModel string,
	respModel string,
	inputTokens int64,
	outputTokens int64,
	durationMs float64,
	finishReason string,
	extraAttrs ...map[string]string,
) error {
	attrs := e.baseAttrs(extraAttrs...)
	attrs[AttrGenAIOperationName] = "chat"
	if provider != "" {
		attrs[AttrGenAISystem] = provider
	}
	if reqModel != "" {
		attrs[AttrGenAIRequestModel] = reqModel
	}
	if respModel != "" {
		attrs[AttrGenAIResponseModel] = respModel
	}
	attrs[AttrGenAIUsageInputTokens] = strconv.FormatInt(inputTokens, 10)
	attrs[AttrGenAIUsageOutputTokens] = strconv.FormatInt(outputTokens, 10)
	if finishReason != "" {
		attrs[AttrGenAIResponseFinishReasons] = finishReason
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	sanitized := SanitizeAttributes(attrs, e.extraCanaries...)
	ts := e.now()

	if err := e.sink.Emit(ctx, TelemetryRecord{
		Kind:       SignalSpan,
		Name:       SpanGenAIChat,
		Timestamp:  ts,
		Severity:   "INFO",
		Body:       SanitizeString(fmt.Sprintf("gen_ai.chat provider=%s model=%s", provider, reqModel), e.extraCanaries...),
		Attributes: maps.Clone(sanitized),
	}); err != nil {
		return err
	}
	if err := e.sink.Emit(ctx, TelemetryRecord{
		Kind:       SignalMetric,
		Name:       MetricGenAIClientTokenUsage,
		Timestamp:  ts,
		MetricVal:  float64(inputTokens + outputTokens),
		MetricUnit: "{token}",
		Attributes: maps.Clone(sanitized),
	}); err != nil {
		return err
	}
	return e.sink.Emit(ctx, TelemetryRecord{
		Kind:       SignalMetric,
		Name:       MetricGenAIClientOperationDuration,
		Timestamp:  ts,
		MetricVal:  durationMs / 1000.0,
		MetricUnit: "s",
		Attributes: maps.Clone(sanitized),
	})
}

// EmitSandboxVerification records whether sandbox isolation was verified or failed closed.
func (e *Emitter) EmitSandboxVerification(
	ctx context.Context,
	verified bool,
	sandboxRuntime string,
	detail string,
	extraAttrs ...map[string]string,
) error {
	eventName := EventSandboxVerified
	severity := "INFO"
	if !verified {
		eventName = EventSandboxVerificationFailed
		severity = "ERROR"
	}

	attrs := e.baseAttrs(extraAttrs...)
	attrs[AttrSandboxVerified] = strconv.FormatBool(verified)
	if sandboxRuntime != "" {
		attrs[AttrSandboxRuntime] = sandboxRuntime
	}
	if detail != "" {
		attrs[AttrPolicyReason] = detail
	}

	return e.emitBundle(ctx, AuditSandboxVerification, SpanSandboxVerify, eventName, MetricSandboxVerificationsTotal, severity,
		fmt.Sprintf("sandbox verified=%t runtime=%s", verified, sandboxRuntime), attrs)
}

// EmitPreflightFailure records a fail-closed host/cluster capability preflight failure.
func (e *Emitter) EmitPreflightFailure(
	ctx context.Context,
	checkName string,
	reason string,
	extraAttrs ...map[string]string,
) error {
	attrs := e.baseAttrs(extraAttrs...)
	if checkName != "" {
		attrs[AttrPreflightCheck] = checkName
	}
	if reason != "" {
		attrs[AttrPreflightReason] = reason
	}

	return e.emitBundle(ctx, AuditPreflightFailure, SpanPreflightCheck, EventPreflightFailed, MetricPreflightFailuresTotal, "ERROR",
		fmt.Sprintf("preflight failed check=%s", checkName), attrs)
}

// EmitRuntimeState records an OpenClaw runtime lifecycle state transition.
func (e *Emitter) EmitRuntimeState(
	ctx context.Context,
	state backend.WorkloadState,
	detail string,
	extraAttrs ...map[string]string,
) error {
	severity := "INFO"
	if state == backend.WorkloadStateDegraded || state == backend.WorkloadStateFailed {
		severity = "WARN"
	}
	attrs := e.baseAttrs(extraAttrs...)
	attrs[AttrRuntimeState] = string(state)
	if detail != "" {
		attrs[AttrPolicyReason] = detail
	}

	return e.emitBundle(ctx, AuditRuntimeState, SpanRuntimeReconcile, EventRuntimeStateChanged, MetricRuntimeStateTransitionsTotal, severity,
		fmt.Sprintf("runtime state=%s", state), attrs)
}

func (e *Emitter) emitBundle(
	ctx context.Context,
	auditType AuditEventType,
	spanName string,
	eventName string,
	metricName string,
	severity string,
	body string,
	rawAttrs map[string]string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sanitizedAttrs := SanitizeAttributes(rawAttrs, e.extraCanaries...)
	sanitizedBody := SanitizeString(body, e.extraCanaries...)
	ts := e.now()

	records := []TelemetryRecord{
		{
			Kind:       SignalSpan,
			EventType:  auditType,
			Name:       spanName,
			Timestamp:  ts,
			Severity:   severity,
			Body:       sanitizedBody,
			Attributes: maps.Clone(sanitizedAttrs),
		},
		{
			Kind:       SignalEvent,
			EventType:  auditType,
			Name:       eventName,
			Timestamp:  ts,
			Severity:   severity,
			Body:       sanitizedBody,
			Attributes: maps.Clone(sanitizedAttrs),
		},
		{
			Kind:       SignalMetric,
			EventType:  auditType,
			Name:       metricName,
			Timestamp:  ts,
			MetricVal:  1,
			MetricUnit: "1",
			Severity:   severity,
			Attributes: maps.Clone(sanitizedAttrs),
		},
	}
	for _, rec := range records {
		if err := e.sink.Emit(ctx, rec); err != nil {
			return err
		}
	}
	return nil
}

// baseAttrs returns caller-supplied extra attributes (minus any reserved stable key)
// overlaid with the stable workload identity attributes. Callers then set the
// signal-specific stable keys, so extras can never spoof openclaw.*, gen_ai.*,
// http.response.status_code, or error.type.
func (e *Emitter) baseAttrs(extra ...map[string]string) map[string]string {
	attrs := map[string]string{}
	for _, m := range extra {
		for k, v := range m {
			if !isPrintableASCIIKey(k) || isReservedAttrKey(k) {
				continue
			}
			attrs[k] = v
		}
	}
	if e.ref.Name != "" {
		attrs[AttrOpenClawName] = e.ref.Name
	}
	if e.ref.Namespace != "" {
		attrs[AttrOpenClawNamespace] = e.ref.Namespace
	}
	if e.ref.Target != "" {
		attrs[AttrOpenClawTarget] = string(e.ref.Target)
	}
	if e.ref.Generation > 0 {
		attrs[AttrOpenClawGeneration] = strconv.FormatInt(e.ref.Generation, 10)
	}
	return attrs
}

func isReservedAttrKey(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	return strings.HasPrefix(lower, "openclaw.") || strings.HasPrefix(lower, "gen_ai.") ||
		lower == AttrHTTPStatusCode || lower == AttrErrorType || lower == AttrServiceName
}

package browser

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxCDPJSONDepth bounds nesting of CDP JSON payloads inspected by the broker.
const maxCDPJSONDepth = 32

// cdpTopLevelKeys is the exact-case allowlist of top-level CDP command keys accepted by the broker.
// "targetId" is the broker routing key (never forwarded as a CDP wire field). "sessionId" is recognized
// only so it can be rejected explicitly: the broker never mints flat CDP sessions for clients.
var cdpTopLevelKeys = map[string]struct{}{
	"id":        {},
	"method":    {},
	"params":    {},
	"targetId":  {},
	"sessionId": {},
}

type cdpParamKind int

const (
	kindString cdpParamKind = iota
	kindNumber
	kindBool
	kindObject
	kindArray
)

type cdpScope int

const (
	// scopeTarget commands MUST address a session-owned page target via top-level targetId.
	scopeTarget cdpScope = iota
	// scopeContext commands carry params.browserContextId, which the broker forces to the session context.
	scopeContext
	// scopeTargetParam commands carry params.targetId, which MUST be a session-owned target.
	scopeTargetParam
)

type cdpMethodSpec struct {
	scope  cdpScope
	params map[string]cdpParamKind
	// urlParam names a required navigation URL param validated by EvaluateURL and replaced by its canonical form.
	urlParam string
}

func pk(kv ...any) map[string]cdpParamKind {
	out := make(map[string]cdpParamKind, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1].(cdpParamKind)
	}
	return out
}

var (
	nodeRefParams = pk("nodeId", kindNumber, "backendNodeId", kindNumber, "objectId", kindString)
)

// allowedCDPMethods is the explicit, exact-case CDP method ALLOWLIST (C-08). Every method not listed
// here is denied by default, including Target.sendMessageToTarget (nested CDP tunnelling),
// Target.exposeDevToolsProtocol, Target.attachTo*, Target.setAutoAttach, Fetch.*, IO.*, Tracing.*,
// SystemInfo.*, Extensions.*, Browser.* and every download/file-chooser/certificate override.
var allowedCDPMethods = map[string]cdpMethodSpec{
	// Page domain (page target only).
	"Page.enable":                        {scope: scopeTarget, params: pk()},
	"Page.disable":                       {scope: scopeTarget, params: pk()},
	"Page.navigate":                      {scope: scopeTarget, params: pk("url", kindString, "transitionType", kindString, "frameId", kindString), urlParam: "url"},
	"Page.reload":                        {scope: scopeTarget, params: pk("ignoreCache", kindBool)},
	"Page.stopLoading":                   {scope: scopeTarget, params: pk()},
	"Page.bringToFront":                  {scope: scopeTarget, params: pk()},
	"Page.getFrameTree":                  {scope: scopeTarget, params: pk()},
	"Page.getLayoutMetrics":              {scope: scopeTarget, params: pk()},
	"Page.captureScreenshot":             {scope: scopeTarget, params: pk("format", kindString, "quality", kindNumber, "clip", kindObject, "fromSurface", kindBool, "captureBeyondViewport", kindBool, "optimizeForSpeed", kindBool)},
	"Runtime.enable":                     {scope: scopeTarget, params: pk()},
	"Runtime.disable":                    {scope: scopeTarget, params: pk()},
	"Runtime.evaluate":                   {scope: scopeTarget, params: pk("expression", kindString, "objectGroup", kindString, "returnByValue", kindBool, "generatePreview", kindBool, "userGesture", kindBool, "awaitPromise", kindBool, "silent", kindBool, "timeout", kindNumber)},
	"Runtime.callFunctionOn":             {scope: scopeTarget, params: pk("functionDeclaration", kindString, "objectId", kindString, "arguments", kindArray, "silent", kindBool, "returnByValue", kindBool, "generatePreview", kindBool, "userGesture", kindBool, "awaitPromise", kindBool, "objectGroup", kindString)},
	"Runtime.getProperties":              {scope: scopeTarget, params: pk("objectId", kindString, "ownProperties", kindBool, "accessorPropertiesOnly", kindBool, "generatePreview", kindBool)},
	"Runtime.releaseObject":              {scope: scopeTarget, params: pk("objectId", kindString)},
	"Runtime.releaseObjectGroup":         {scope: scopeTarget, params: pk("objectGroup", kindString)},
	"DOM.enable":                         {scope: scopeTarget, params: pk()},
	"DOM.disable":                        {scope: scopeTarget, params: pk()},
	"DOM.getDocument":                    {scope: scopeTarget, params: pk("depth", kindNumber, "pierce", kindBool)},
	"DOM.querySelector":                  {scope: scopeTarget, params: pk("nodeId", kindNumber, "selector", kindString)},
	"DOM.querySelectorAll":               {scope: scopeTarget, params: pk("nodeId", kindNumber, "selector", kindString)},
	"DOM.getOuterHTML":                   {scope: scopeTarget, params: nodeRefParams},
	"DOM.getBoxModel":                    {scope: scopeTarget, params: nodeRefParams},
	"DOM.focus":                          {scope: scopeTarget, params: nodeRefParams},
	"DOM.describeNode":                   {scope: scopeTarget, params: pk("nodeId", kindNumber, "backendNodeId", kindNumber, "objectId", kindString, "depth", kindNumber, "pierce", kindBool)},
	"DOM.resolveNode":                    {scope: scopeTarget, params: pk("nodeId", kindNumber, "backendNodeId", kindNumber, "objectGroup", kindString)},
	"DOM.scrollIntoViewIfNeeded":         {scope: scopeTarget, params: pk("nodeId", kindNumber, "backendNodeId", kindNumber, "objectId", kindString, "rect", kindObject)},
	"Input.dispatchMouseEvent":           {scope: scopeTarget, params: pk("type", kindString, "x", kindNumber, "y", kindNumber, "modifiers", kindNumber, "timestamp", kindNumber, "button", kindString, "buttons", kindNumber, "clickCount", kindNumber, "force", kindNumber, "deltaX", kindNumber, "deltaY", kindNumber, "pointerType", kindString)},
	"Input.dispatchKeyEvent":             {scope: scopeTarget, params: pk("type", kindString, "modifiers", kindNumber, "timestamp", kindNumber, "text", kindString, "unmodifiedText", kindString, "keyIdentifier", kindString, "code", kindString, "key", kindString, "windowsVirtualKeyCode", kindNumber, "nativeVirtualKeyCode", kindNumber, "autoRepeat", kindBool, "isKeypad", kindBool, "isSystemKey", kindBool, "location", kindNumber)},
	"Input.insertText":                   {scope: scopeTarget, params: pk("text", kindString)},
	"Network.enable":                     {scope: scopeTarget, params: pk()},
	"Network.disable":                    {scope: scopeTarget, params: pk()},
	"Network.getCookies":                 {scope: scopeTarget, params: pk("urls", kindArray)},
	"Network.setCookie":                  {scope: scopeTarget, params: pk("name", kindString, "value", kindString, "url", kindString, "domain", kindString, "path", kindString, "secure", kindBool, "httpOnly", kindBool, "sameSite", kindString, "expires", kindNumber)},
	"Emulation.setDeviceMetricsOverride": {scope: scopeTarget, params: pk("width", kindNumber, "height", kindNumber, "deviceScaleFactor", kindNumber, "mobile", kindBool)},
	"Emulation.setUserAgentOverride":     {scope: scopeTarget, params: pk("userAgent", kindString, "acceptLanguage", kindString, "platform", kindString)},

	// BrowserContext-scoped commands: params.browserContextId is forced to the session context.
	"Storage.getCookies":   {scope: scopeContext, params: pk("browserContextId", kindString)},
	"Storage.setCookies":   {scope: scopeContext, params: pk("cookies", kindArray, "browserContextId", kindString)},
	"Storage.clearCookies": {scope: scopeContext, params: pk("browserContextId", kindString)},
	"Target.createTarget":  {scope: scopeContext, params: pk("url", kindString, "browserContextId", kindString, "width", kindNumber, "height", kindNumber, "background", kindBool, "newWindow", kindBool), urlParam: "url"},

	// Target management on session-owned targets only.
	"Target.closeTarget":    {scope: scopeTargetParam, params: pk("targetId", kindString)},
	"Target.activateTarget": {scope: scopeTargetParam, params: pk("targetId", kindString)},
	"Target.getTargetInfo":  {scope: scopeTargetParam, params: pk("targetId", kindString)},
}

// deniedCDPMethodReasons documents why notable dangerous methods are denied. Enforcement is the
// allowlist above; this table only produces explicit audit messages.
var deniedCDPMethodReasons = map[string]string{
	"DOM.setFileInputFiles":                 "DOM.setFileInputFiles is blocked (prevents sandbox/host file exfiltration)",
	"Page.handleFileChooser":                "Page.handleFileChooser is blocked (file exfiltration)",
	"Page.setInterceptFileChooserDialog":    "Page.setInterceptFileChooserDialog is blocked (file exfiltration)",
	"Browser.setDownloadBehavior":           "Browser.setDownloadBehavior is blocked (prevents arbitrary filesystem writes)",
	"Page.setDownloadBehavior":              "Page.setDownloadBehavior is blocked (prevents arbitrary filesystem writes)",
	"Security.setIgnoreCertificateErrors":   "Security.setIgnoreCertificateErrors is blocked (TLS verification cannot be disabled)",
	"Security.setOverrideCertificateErrors": "Security.setOverrideCertificateErrors is blocked (TLS verification cannot be disabled)",
	"Target.sendMessageToTarget":            "Target.sendMessageToTarget is blocked (tunnels unchecked nested CDP messages)",
	"Target.exposeDevToolsProtocol":         "Target.exposeDevToolsProtocol is blocked (exposes raw CDP to page JavaScript)",
	"Target.attachToBrowserTarget":          "Target.attachToBrowserTarget is blocked (browser-wide CDP session)",
	"Target.attachToTarget":                 "Target.attachToTarget is blocked (flat sessions are broker-managed)",
	"Target.setAutoAttach":                  "Target.setAutoAttach is blocked (flat sessions are broker-managed)",
	"Target.getTargets":                     "Target.getTargets is blocked (cross-session enumeration)",
	"Target.createBrowserContext":           "Target.createBrowserContext is blocked (BrowserContexts are broker-managed per session)",
	"Target.getBrowserContexts":             "Target.getBrowserContexts is blocked (prevents cross-session enumeration)",
	"Target.disposeBrowserContext":          "Target.disposeBrowserContext is blocked (BrowserContext lifecycle is broker-managed)",
	"Fetch.continueRequest":                 "Fetch.continueRequest is blocked (request URL rewrite bypasses URL policy)",
	"Network.continueInterceptedRequest":    "Network.continueInterceptedRequest is blocked (request URL rewrite bypasses URL policy)",
	"Extensions.loadUnpacked":               "Extensions.loadUnpacked is blocked (arbitrary extension code)",
	"Browser.grantPermissions":              "Browser.grantPermissions is blocked",
	"Browser.setPermission":                 "Browser.setPermission is blocked",
	"Browser.close":                         "Browser.close is blocked (sessions cannot terminate the shared browser daemon)",
	"Browser.crash":                         "Browser.crash is blocked (DoS protection)",
	"Browser.crashGpuProcess":               "Browser.crashGpuProcess is blocked (DoS protection)",
	"Page.setDocumentContent":               "Page.setDocumentContent is blocked",
	"Page.navigateToHistoryEntry":           "Page.navigateToHistoryEntry is blocked (navigation without URL policy)",
	"IO.read":                               "IO.read is blocked (stream/file read)",
}

// CanonicalizeCDPCommand strictly decodes a single JSON-RPC CDP command, enforces the exact-case
// method allowlist, per-method params schema, URL policy, sessionId/targetId rules, and forces
// params.browserContextId to the session context for context-scoped commands. It returns the ONLY
// representation the broker forwards upstream: canonical re-marshaled params plus a routing targetId.
//
// Strictness defeats parser differentials: duplicate keys (compared case-insensitively) are rejected
// at every nesting level, unknown or wrong-case keys are rejected, and invalid UTF-8 or trailing data
// is rejected, so Go, the fake upstream and Chromium all observe the same message.
func (e *BrokerEvaluator) CanonicalizeCDPCommand(ctx context.Context, payload []byte) (CDPCommandRequest, error) {
	return e.canonicalizeCDPCommand(ctx, payload, "")
}

func (e *BrokerEvaluator) canonicalizeCDPCommand(ctx context.Context, payload []byte, boundTarget string) (CDPCommandRequest, error) {
	if len(payload) == 0 {
		return CDPCommandRequest{}, fmt.Errorf("%w: empty CDP message", ErrBrokerPolicyDenied)
	}
	if len(payload) > MaxCDPMessageBytes {
		return CDPCommandRequest{}, fmt.Errorf("%w: CDP message exceeds %d bytes", ErrBrokerPolicyDenied, MaxCDPMessageBytes)
	}
	top, err := decodeStrictJSONObject(payload)
	if err != nil {
		return CDPCommandRequest{}, fmt.Errorf("%w: malformed CDP JSON: %v", ErrBrokerPolicyDenied, err)
	}
	for k := range top {
		if _, ok := cdpTopLevelKeys[k]; !ok {
			return CDPCommandRequest{}, fmt.Errorf("%w: unknown top-level CDP key %q", ErrBrokerPolicyDenied, k)
		}
	}
	if _, present := top["sessionId"]; present {
		return CDPCommandRequest{}, fmt.Errorf("%w: sessionId is not accepted (flat CDP sessions are broker-managed; address targets by targetId)", ErrBrokerPolicyDenied)
	}

	idNum, ok := top["id"].(json.Number)
	if !ok {
		return CDPCommandRequest{}, fmt.Errorf("%w: CDP message requires a numeric id", ErrBrokerPolicyDenied)
	}
	id, err := strconv.ParseInt(idNum.String(), 10, 64)
	if err != nil || id < 0 {
		return CDPCommandRequest{}, fmt.Errorf("%w: CDP id must be a non-negative integer", ErrBrokerPolicyDenied)
	}

	method, ok := top["method"].(string)
	if !ok || method == "" {
		return CDPCommandRequest{}, fmt.Errorf("%w: CDP message missing method", ErrBrokerPolicyDenied)
	}
	spec, allowed := allowedCDPMethods[method]
	if !allowed {
		if reason, known := deniedCDPMethodReasons[method]; known {
			return CDPCommandRequest{}, fmt.Errorf("%w: %s", ErrBrokerPolicyDenied, reason)
		}
		return CDPCommandRequest{}, fmt.Errorf("%w: CDP method %q is not on the broker allowlist (C-08 default deny)", ErrBrokerPolicyDenied, method)
	}

	params := map[string]any{}
	if rawParams, present := top["params"]; present {
		obj, isObj := rawParams.(map[string]any)
		if !isObj {
			return CDPCommandRequest{}, fmt.Errorf("%w: CDP params must be a JSON object", ErrBrokerPolicyDenied)
		}
		params = obj
	}
	for k, v := range params {
		kind, known := spec.params[k]
		if !known {
			return CDPCommandRequest{}, fmt.Errorf("%w: param %q is not permitted for %s", ErrBrokerPolicyDenied, k, method)
		}
		if !matchesParamKind(v, kind) {
			return CDPCommandRequest{}, fmt.Errorf("%w: param %q has wrong JSON type for %s", ErrBrokerPolicyDenied, k, method)
		}
	}

	if spec.urlParam != "" {
		rawURL, _ := params[spec.urlParam].(string)
		if rawURL == "" {
			return CDPCommandRequest{}, fmt.Errorf("%w: %s requires an explicit http(s) %s", ErrBrokerPolicyDenied, method, spec.urlParam)
		}
		canonical, err := e.CanonicalTargetURL(ctx, rawURL)
		if err != nil {
			return CDPCommandRequest{}, fmt.Errorf("%w (%s): %v", ErrBrokerPolicyDenied, method, err)
		}
		params[spec.urlParam] = canonical
	}

	var targetID string
	if rawTarget, present := top["targetId"]; present {
		s, isStr := rawTarget.(string)
		if !isStr || !isSafeTargetID(s) {
			return CDPCommandRequest{}, fmt.Errorf("%w: invalid targetId", ErrBrokerPolicyDenied)
		}
		targetID = s
	}

	switch spec.scope {
	case scopeTarget:
		if boundTarget != "" {
			if targetID != "" && targetID != boundTarget {
				return CDPCommandRequest{}, fmt.Errorf("%w: command targets a different page", ErrBrokerPolicyDenied)
			}
			targetID = boundTarget
		}
		if targetID == "" {
			return CDPCommandRequest{}, fmt.Errorf("%w: %s must address a session-owned target via targetId", ErrBrokerPolicyDenied, method)
		}
	case scopeContext:
		if targetID != "" || boundTarget != "" {
			return CDPCommandRequest{}, fmt.Errorf("%w: %s is BrowserContext-scoped and must not carry targetId", ErrBrokerPolicyDenied, method)
		}
		if e.policy.BrowserContextID == "" {
			return CDPCommandRequest{}, fmt.Errorf("%w: session has no isolated BrowserContext (fail-closed)", ErrBrokerPolicyDenied)
		}
		if bc, present := params["browserContextId"]; present && bc != e.policy.BrowserContextID {
			return CDPCommandRequest{}, fmt.Errorf("%w: cross-session browserContextId %v denied", ErrBrokerPolicyDenied, bc)
		}
		// Always inject: omitting browserContextId would target Chromium's shared default context.
		params["browserContextId"] = e.policy.BrowserContextID
	case scopeTargetParam:
		p, _ := params["targetId"].(string)
		if !isSafeTargetID(p) {
			return CDPCommandRequest{}, fmt.Errorf("%w: %s requires a valid params.targetId", ErrBrokerPolicyDenied, method)
		}
		if boundTarget != "" || (targetID != "" && targetID != p) {
			return CDPCommandRequest{}, fmt.Errorf("%w: conflicting targetId and params.targetId", ErrBrokerPolicyDenied)
		}
		targetID = p
	}

	canonicalParams, err := marshalCanonicalJSON(params)
	if err != nil {
		return CDPCommandRequest{}, fmt.Errorf("%w: failed to canonicalize params: %v", ErrBrokerPolicyDenied, err)
	}
	return CDPCommandRequest{
		ID:       id,
		Method:   method,
		Params:   canonicalParams,
		TargetID: targetID,
	}, nil
}

func matchesParamKind(v any, kind cdpParamKind) bool {
	switch kind {
	case kindString:
		_, ok := v.(string)
		return ok
	case kindNumber:
		_, ok := v.(json.Number)
		return ok
	case kindBool:
		_, ok := v.(bool)
		return ok
	case kindObject:
		_, ok := v.(map[string]any)
		return ok
	case kindArray:
		_, ok := v.([]any)
		return ok
	}
	return false
}

// decodeStrictJSONObject decodes data as exactly one JSON object using a token-level decoder that
// rejects invalid UTF-8, duplicate keys (case-insensitive, at every depth), excessive nesting and
// trailing data. Numbers are preserved as json.Number.
func decodeStrictJSONObject(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("payload is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("payload must be a JSON object")
	}
	obj, err := decodeStrictObjectBody(dec, 1)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after JSON object")
	}
	return obj, nil
}

func decodeStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxCDPJSONDepth {
		return nil, fmt.Errorf("JSON nesting exceeds %d levels", maxCDPJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return decodeStrictObjectBody(dec, depth)
		case '[':
			arr := []any{}
			for dec.More() {
				v, err := decodeStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if end, err := dec.Token(); err != nil || end != json.Delim(']') {
				return nil, errors.New("unterminated JSON array")
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected delimiter %q", t)
		}
	case string, json.Number, bool, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("unexpected JSON token %T", tok)
	}
}

func decodeStrictObjectBody(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > maxCDPJSONDepth {
		return nil, fmt.Errorf("JSON nesting exceeds %d levels", maxCDPJSONDepth)
	}
	obj := map[string]any{}
	folded := map[string]string{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("JSON object key must be a string")
		}
		fk := foldJSONKey(key)
		if prev, dup := folded[fk]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q (conflicts with %q, compared case-insensitively)", key, prev)
		}
		folded[fk] = key
		v, err := decodeStrictValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		obj[key] = v
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return nil, errors.New("unterminated JSON object")
	}
	return obj, nil
}

// foldJSONKey folds keys so that every case variant Go's encoding/json would treat as equal
// (including Unicode folds such as U+017F and U+212A) collides.
func foldJSONKey(k string) string {
	return strings.ToLower(strings.ToUpper(k))
}

func marshalCanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

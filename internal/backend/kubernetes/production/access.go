package production

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/doctor/logtext"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Agent Substrate v1.0.1 router identity (go.ate.dev/substrate internal/ateclient router.go).
const (
	GatewayPort         = 18789
	routerService       = "atenet-router"
	routerConnectPort   = 8444
	routerServerName    = "atenet-router." + SubstrateNamespace + ".svc"
	routerClientSA      = "atenet-client"
	routerRequester     = "kubeclaw"
	routerTargetHeader  = "ate-target-actor"
	podIdentitySigner   = "podidentity.podcert.ate.dev/identity"
	routerCertTimeout   = 2 * time.Minute
	logLabelActor       = "ate.actor.name"
	logLabelAtespace    = "ate.atespace"
	logLabelContainer   = "ate.actor.container.name"
	logReservedPrefix   = "ate."
	logGatewayContainer = "openclaw"
)

// ErrNotRunning marks a deployed workload that is not running on any worker.
var ErrNotRunning = errors.New("workload not running")

// Placement is where the runtime runs a workload. Implementation IDs: advanced output only.
type Placement struct {
	Atespace, Actor, WorkerNamespace, WorkerPod, State string
}

// Placement looks up the workload's runtime placement.
func (l *Live) Placement(ctx context.Context, in *intent.OpenClawIntent) (Placement, error) {
	as, name, err := l.Stack.Directory.Register(in)
	if err != nil {
		return Placement{}, err
	}
	a, err := l.sub.GetActor(ctx, as, name)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return Placement{Atespace: as, Actor: name}, backend.ErrNotFound
		}
		return Placement{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	return Placement{Atespace: as, Actor: name, WorkerNamespace: a.WorkerNamespace, WorkerPod: a.WorkerPod, State: string(a.State)}, nil
}

func (p Placement) running() bool {
	return p.WorkerPod != "" && p.WorkerNamespace != "" && p.State == string(substrate.ActorStateRunning)
}

// GatewayLogs writes the OpenClaw Gateway's log lines to w. With follow it streams until ctx
// ends, reattaching when the workload moves or restarts.
func (l *Live) GatewayLogs(ctx context.Context, in *intent.OpenClawIntent, w io.Writer, follow bool) error {
	return streamLogs(ctx, l.Clientset, func(c context.Context) (Placement, error) { return l.Placement(c, in) }, w, follow, 2*time.Second)
}

func streamLogs(ctx context.Context, cs kubernetes.Interface, place func(context.Context) (Placement, error), w io.Writer, follow bool, poll time.Duration) error {
	var cursor logCursor
	var scrub logtext.Stream
	for {
		p, err := place(ctx)
		if err != nil {
			return err
		}
		if p.running() {
			// Read a bounded snapshot each poll: a worker can keep streaming other
			// workloads forever after this workload moves to another worker.
			opts := &corev1.PodLogOptions{Timestamps: true}
			if !cursor.at.IsZero() && cursor.worker == p.WorkerNamespace+"/"+p.WorkerPod {
				opts.SinceTime = &metav1.Time{Time: cursor.at}
			}
			rc, err := cs.CoreV1().Pods(p.WorkerNamespace).GetLogs(p.WorkerPod, opts).Stream(ctx)
			if err != nil {
				if ctx.Err() != nil && follow {
					return nil
				}
				if !follow || !apierrors.IsNotFound(err) {
					return fmt.Errorf("%w: %v", ErrUnreachable, err)
				}
			} else {
				err = copyFiltered(rc, w, p, &cursor, &scrub)
				_ = rc.Close()
				if err != nil {
					if ctx.Err() != nil && follow {
						return nil
					}
					return err
				}
			}
		} else if !follow {
			return ErrNotRunning
		}
		if !follow {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}

// Kubernetes timestamps can repeat. Count matching records at the boundary so
// following a log neither reprints old records nor drops equal-time siblings.
type logCursor struct {
	at     time.Time
	count  int
	worker string
}

func copyFiltered(r io.Reader, w io.Writer, p Placement, cursor *logCursor, scrub *logtext.Stream) error {
	worker := p.WorkerNamespace + "/" + p.WorkerPod
	if cursor.worker != worker {
		*cursor = logCursor{worker: worker}
	}
	previous, skip := cursor.at, cursor.count
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		ts, line := splitTimestamp(sc.Text())
		if ts.IsZero() || ts.Before(previous) {
			continue
		}
		out, ok := FilterLogLine(line, p.Atespace, p.Actor)
		if !ok {
			continue
		}
		if ts.Equal(previous) && skip > 0 {
			skip--
			continue
		}
		if _, err := fmt.Fprintln(w, scrub.Line(out)); err != nil {
			return err
		}
		if !ts.Equal(cursor.at) {
			cursor.at = ts
			cursor.count = 0
		}
		cursor.count++
	}
	return sc.Err()
}

func splitTimestamp(s string) (time.Time, string) {
	head, rest, ok := strings.Cut(s, " ")
	if !ok {
		return time.Time{}, s
	}
	t, err := time.Parse(time.RFC3339Nano, head)
	if err != nil {
		return time.Time{}, s
	}
	return t, rest
}

// FilterLogLine keeps a worker log line only when the runtime attributes it to this workload's
// own containers, and strips the runtime's reserved labels. Unattributed lines are dropped: a
// worker can host other workloads.
func FilterLogLine(line, atespace, actor string) (string, bool) {
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || atespace == "" || actor == "" {
		return "", false
	}
	var match bool
	for _, key := range []string{"logging.googleapis.com/labels", "labels"} {
		labels, ok := m[key].(map[string]any)
		if !ok {
			continue
		}
		name, _ := labels[logLabelActor].(string)
		if name == "" {
			continue
		}
		as, _ := labels[logLabelAtespace].(string)
		ctr, hasCtr := labels[logLabelContainer].(string)
		match = name == actor && as == atespace && hasCtr && ctr == logGatewayContainer
		break
	}
	if !match {
		return "", false
	}
	for _, key := range []string{"logging.googleapis.com/labels", "labels"} {
		if labels, ok := m[key].(map[string]any); ok {
			for k := range labels {
				if strings.HasPrefix(k, logReservedPrefix) {
					delete(labels, k)
				}
			}
			if len(labels) == 0 {
				delete(m, key)
			}
		}
	}
	if msg, ok := m["message"].(string); ok && len(m) <= 3 {
		return msg, true
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return "", false
	}
	return strings.TrimSpace(buf.String()), true
}

// GatewayTunnel forwards loopback connections to the deployed OpenClaw Gateway through the
// runtime's authenticated router. It creates only a short-lived certificate request.
type GatewayTunnel struct {
	addr  string
	tls   *tls.Config
	ref   Placement
	stop  func()
	certs *routerCerts
}

// OpenGatewayTunnel prepares the router connection for in's gateway.
func (l *Live) OpenGatewayTunnel(ctx context.Context, in *intent.OpenClawIntent) (*GatewayTunnel, error) {
	p, err := l.Placement(ctx, in)
	if err != nil {
		return nil, err
	}
	roots, err := ateapiRoots(ctx, l.dyn)
	if err != nil {
		return nil, err
	}
	certs := &routerCerts{dyn: l.dyn}
	if _, err := certs.get(ctx); err != nil {
		return nil, fmt.Errorf("%w: router client certificate: %v", ErrUnreachable, err)
	}
	pod, port, err := servicePod(ctx, l.Clientset, SubstrateNamespace, routerService, routerConnectPort)
	if err != nil {
		return nil, fmt.Errorf("%w: router: %v", ErrUnreachable, err)
	}
	local, stop, err := forwardPod(l.rest, SubstrateNamespace, pod, port)
	if err != nil {
		return nil, fmt.Errorf("%w: router tunnel: %v", ErrUnreachable, err)
	}
	t := &GatewayTunnel{
		addr: fmt.Sprintf("127.0.0.1:%d", local), ref: p, stop: stop, certs: certs,
		tls: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: routerServerName},
	}
	t.tls.GetClientCertificate = func(i *tls.CertificateRequestInfo) (*tls.Certificate, error) { return certs.get(i.Context()) }
	return t, nil
}

// Close stops the router tunnel.
func (t *GatewayTunnel) Close() { t.stop() }

// Placement is where the tunnel points (advanced output only).
func (t *GatewayTunnel) Placement() Placement { return t.ref }

// Dial opens one connection to the gateway port.
func (t *GatewayTunnel) Dial(ctx context.Context) (net.Conn, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, t.tls.Clone())
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	stopOnCancel := context.AfterFunc(ctx, func() { _ = tc.Close() })
	defer stopOnCancel()
	dest := net.JoinHostPort(t.ref.Actor, strconv.Itoa(GatewayPort))
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: dest}, Host: dest,
		Header: http.Header{routerTargetHeader: []string{t.ref.Atespace + "/" + t.ref.Actor}}}
	if err := req.Write(tc); err != nil {
		_ = tc.Close()
		return nil, err
	}
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		_ = tc.Close()
		return nil, fmt.Errorf("router refused the connection: %s", resp.Status)
	}
	return &bufConn{Conn: tc, r: br}, nil
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Serve accepts on lis and forwards each connection until ctx ends.
func (t *GatewayTunnel) Serve(ctx context.Context, lis net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = lis.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := lis.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			up, err := t.Dial(ctx)
			if err != nil {
				return
			}
			defer up.Close()
			pipe(ctx, c, up)
		}()
	}
}

func pipe(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = a.Close(); _ = b.Close() })
	defer stop()
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

// servicePod resolves a service port to a running backing pod and its container port.
func servicePod(ctx context.Context, cs kubernetes.Interface, ns, name string, port int32) (string, int, error) {
	svc, err := cs.CoreV1().Services(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", 0, err
	}
	var target intstr.IntOrString
	found := false
	for _, p := range svc.Spec.Ports {
		if p.Port == port {
			target, found = p.TargetPort, true
		}
	}
	if !found {
		return "", 0, fmt.Errorf("service %s has no port %d", name, port)
	}
	pods, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: metav1.FormatLabelSelector(&metav1.LabelSelector{MatchLabels: svc.Spec.Selector})})
	if err != nil {
		return "", 0, err
	}
	for _, p := range pods.Items {
		if p.Status.Phase != corev1.PodRunning || p.DeletionTimestamp != nil {
			continue
		}
		switch {
		case target.Type == intstr.Int && target.IntVal != 0:
			return p.Name, int(target.IntVal), nil
		case target.Type == intstr.String && target.StrVal != "":
			for _, c := range p.Spec.Containers {
				for _, cp := range c.Ports {
					if cp.Name == target.StrVal {
						return p.Name, int(cp.ContainerPort), nil
					}
				}
			}
		default:
			return p.Name, int(port), nil
		}
	}
	return "", 0, errors.New("no running router pod")
}

// routerCerts obtains and caches the router client certificate (PodCertificateRequest).
type routerCerts struct {
	dyn       dynamic.Interface
	mu        sync.Mutex
	cert      *tls.Certificate
	refreshAt time.Time
}

func (c *routerCerts) get(ctx context.Context) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && time.Now().Before(c.refreshAt) {
		return c.cert, nil
	}
	cert, err := requestCertificate(ctx, c.dyn)
	if err != nil {
		if c.cert != nil && time.Now().Before(c.cert.Leaf.NotAfter) {
			c.refreshAt = time.Now().Add(time.Minute)
			return c.cert, nil
		}
		return nil, err
	}
	c.cert = &cert
	c.refreshAt = cert.Leaf.NotBefore.Add(cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore) / 2)
	return c.cert, nil
}

var pcrGVRs = []schema.GroupVersionResource{
	{Group: "certificates.k8s.io", Version: "v1", Resource: "podcertificaterequests"},
	{Group: "certificates.k8s.io", Version: "v1beta1", Resource: "podcertificaterequests"},
}

// requestCertificate asks the runtime's pod-identity signer for a router client certificate.
// It uses the dynamic client: the cluster API (stubPKCS10Request) is newer than client-go here.
func requestCertificate(ctx context.Context, dyn dynamic.Interface) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"generateName": routerRequester + "-", "namespace": SubstrateNamespace},
		"spec": map[string]any{
			"signerName": podIdentitySigner, "podName": routerRequester, "podUID": string(uuid.NewUUID()),
			"serviceAccountName": routerClientSA, "serviceAccountUID": string(uuid.NewUUID()),
			"nodeName": routerRequester, "nodeUID": string(uuid.NewUUID()),
			"maxExpirationSeconds": int64(24 * 60 * 60),
			"stubPKCS10Request":    base64.StdEncoding.EncodeToString(csr),
		},
	}}
	var pcrs dynamic.ResourceInterface
	var created *unstructured.Unstructured
	for _, gvr := range pcrGVRs {
		obj.SetAPIVersion(gvr.GroupVersion().String())
		obj.SetKind("PodCertificateRequest")
		pcrs = dyn.Resource(gvr).Namespace(SubstrateNamespace)
		if created, err = pcrs.Create(ctx, obj, metav1.CreateOptions{}); err == nil || !apierrors.IsNotFound(err) {
			break
		}
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	defer func() {
		dc, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = pcrs.Delete(dc, created.GetName(), metav1.DeleteOptions{})
	}()
	var chain string
	err = wait.PollUntilContextTimeout(ctx, 500*time.Millisecond, routerCertTimeout, true, func(ctx context.Context) (bool, error) {
		got, err := pcrs.Get(ctx, created.GetName(), metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		conds, _, _ := unstructured.NestedSlice(got.Object, "status", "conditions")
		for _, raw := range conds {
			cond, _ := raw.(map[string]any)
			if cond["status"] != string(metav1.ConditionTrue) {
				continue
			}
			switch cond["type"] {
			case "Issued":
				chain, _, _ = unstructured.NestedString(got.Object, "status", "certificateChain")
				return true, nil
			case "Denied", "Failed":
				return false, fmt.Errorf("%v: %v", cond["type"], cond["message"])
			}
		}
		return false, nil
	})
	if err != nil {
		return tls.Certificate{}, err
	}
	cert := tls.Certificate{PrivateKey: key}
	for rest := []byte(chain); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		cert.Certificate = append(cert.Certificate, b.Bytes)
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, errors.New("certificate request issued no certificates")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	if !key.PublicKey.Equal(leaf.PublicKey) {
		return tls.Certificate{}, errors.New("issued certificate does not carry the requested key")
	}
	cert.Leaf = leaf
	return cert, nil
}

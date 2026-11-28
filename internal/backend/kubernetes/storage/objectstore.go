package storage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// ObjectStoreCredentials are S3 SigV4 access keys. They are never logged or
// returned in errors; String and GoString redact them.
type ObjectStoreCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
}

func (ObjectStoreCredentials) String() string   { return "ObjectStoreCredentials{redacted}" }
func (ObjectStoreCredentials) GoString() string { return "ObjectStoreCredentials{redacted}" }

// ObjectStoreCredentialSource resolves credentials by reference at call time.
type ObjectStoreCredentialSource func(ctx context.Context) (ObjectStoreCredentials, error)

// SecretRefCredentialSource reads credentials from a Kubernetes Secret by
// reference (namespace/name, keys). Errors never include Secret data.
func SecretRefCredentialSource(kube kubernetes.Interface, namespace, name, accessKeyKey, secretKeyKey string) ObjectStoreCredentialSource {
	return func(ctx context.Context) (ObjectStoreCredentials, error) {
		if kube == nil || namespace == "" || name == "" || accessKeyKey == "" || secretKeyKey == "" {
			return ObjectStoreCredentials{}, storageUnavailable("object-store credential Secret reference is incomplete")
		}
		s, err := kube.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return ObjectStoreCredentials{}, storageUnavailable("object-store credential Secret " + namespace + "/" + name + " is unreadable")
		}
		return credsFromSecret(s, accessKeyKey, secretKeyKey)
	}
}

func credsFromSecret(s *corev1.Secret, ak, sk string) (ObjectStoreCredentials, error) {
	c := ObjectStoreCredentials{AccessKeyID: string(s.Data[ak]), SecretAccessKey: string(s.Data[sk])}
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return ObjectStoreCredentials{}, storageUnavailable("object-store credential Secret is missing the referenced keys")
	}
	return c, nil
}

// ObjectInfo is one listed object.
type ObjectInfo struct {
	Key  string
	Size int64
}

// S3ObjectStoreClientConfig configures S3ObjectStoreClient.
type S3ObjectStoreClientConfig struct {
	// Store must pass ValidateObjectStoreConfig (HTTPS, TLS, SSE, scoped IAM).
	Store ObjectStoreConfig
	// RootCAs is the explicit trust bundle. Required (no system roots).
	RootCAs *x509.CertPool
	// ServerName pins the TLS server name. Defaults to the endpoint host.
	ServerName  string
	Credentials ObjectStoreCredentialSource
	Timeout     time.Duration
	MaxPages    int
	// DialContext overrides the transport dialer (tests).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	Now         func() time.Time
}

// S3ObjectStoreClient is a read/probe S3 client with SigV4 path-style
// requests. It never follows redirects, never uses a proxy, refuses keys
// outside the configured prefix and keeps only HTTP status codes in errors.
type S3ObjectStoreClient struct {
	endpoint *url.URL
	bucket   string
	region   string
	prefix   string
	creds    ObjectStoreCredentialSource
	http     *http.Client
	maxPages int
	now      func() time.Time
}

var _ SnapshotObjectReader = (*S3ObjectStoreClient)(nil)

// NewS3ObjectStoreClient validates cfg fail-closed.
func NewS3ObjectStoreClient(cfg S3ObjectStoreClientConfig) (*S3ObjectStoreClient, error) {
	if err := ValidateObjectStoreConfig(cfg.Store); err != nil {
		return nil, err
	}
	if cfg.RootCAs == nil {
		return nil, storageUnavailable("object-store TLS root CAs must be set (no system-roots or insecure fallback)")
	}
	if cfg.Credentials == nil {
		return nil, storageUnavailable("object-store credential source must be set")
	}
	u, err := url.Parse(strings.TrimSpace(cfg.Store.Endpoint))
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return nil, storageUnavailable("object-store endpoint must be https://host[:port] with no path")
	}
	sn := strings.TrimSpace(cfg.ServerName)
	if sn == "" {
		sn = u.Hostname()
	}
	tr := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs, ServerName: sn},
		DialContext:         cfg.DialContext,
		ForceAttemptHTTP2:   false,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	c := &S3ObjectStoreClient{
		endpoint: &url.URL{Scheme: "https", Host: u.Host},
		bucket:   strings.TrimSpace(cfg.Store.Bucket),
		region:   strings.TrimSpace(cfg.Store.Region),
		prefix:   strings.TrimSpace(cfg.Store.Prefix),
		creds:    cfg.Credentials,
		http: &http.Client{Transport: tr, Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		maxPages: cfg.MaxPages,
		now:      cfg.Now,
	}
	if c.region == "" {
		c.region = "us-east-1"
	}
	if c.maxPages <= 0 {
		c.maxPages = 100
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c, nil
}

func (c *S3ObjectStoreClient) Bucket() string      { return c.bucket }
func (c *S3ObjectStoreClient) ScopePrefix() string { return c.prefix }

func objectStoreErr(op string, code int) error {
	msg := fmt.Sprintf("object-store %s failed: http status %d", op, code)
	switch {
	case code == http.StatusNotFound:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeNotFound, msg, "verify the snapshot exists", backend.ErrNotFound)
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeBackendUnavailable, msg, "check the object-store credential reference and bucket policy", backend.ErrBackendUnavailable)
	case code >= 300 && code < 400:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeBackendUnavailable, msg, "object-store redirects are refused", backend.ErrBackendUnavailable)
	default:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeTransient, msg, "retry once the object store is healthy", backend.ErrTransient)
	}
}

func objectStoreTransportErr(op string) error {
	return backend.NewError(intent.TargetKubernetes, backend.ComponentStorage, backend.ErrorCodeBackendUnavailable,
		"object-store "+op+" failed: transport error", "check object-store reachability and TLS trust", backend.ErrBackendUnavailable)
}

// validateObjectKey rejects traversal, empty segments and control characters.
func validateObjectKey(key string) error {
	if err := validateObjectKeyPrefix("key", key); err != nil {
		return storageViolation("object key is not a scoped relative key")
	}
	return nil
}

func (c *S3ObjectStoreClient) inScope(key string) bool {
	p := strings.TrimSuffix(c.prefix, "/")
	return key == p || strings.HasPrefix(key, p+"/")
}

// HeadBucket verifies reachability, TLS and credentials.
func (c *S3ObjectStoreClient) HeadBucket(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodHead, "", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return objectStoreErr("HeadBucket", resp.StatusCode)
	}
	return nil
}

type listResult struct {
	XMLName               xml.Name `xml:"ListBucketResult"`
	Name                  string   `xml:"Name"`
	IsTruncated           bool     `xml:"IsTruncated"`
	NextContinuationToken string   `xml:"NextContinuationToken"`
	Contents              []struct {
		Key  string `xml:"Key"`
		Size int64  `xml:"Size"`
	} `xml:"Contents"`
}

// ListObjects lists keys under prefix (must be within the scope prefix).
func (c *S3ObjectStoreClient) ListObjects(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	if err := validateObjectKey(prefix); err != nil {
		return nil, err
	}
	if !c.inScope(strings.TrimSuffix(prefix, "/")) {
		return nil, storageViolation("list prefix is outside the configured object store prefix")
	}
	var out []ObjectInfo
	token := ""
	for page := 0; ; page++ {
		if page >= c.maxPages {
			return nil, storageViolation("object listing exceeded the page bound")
		}
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := c.do(ctx, http.MethodGet, "", q)
		if err != nil {
			return nil, err
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, objectStoreErr("ListObjectsV2", resp.StatusCode)
		}
		if rerr != nil || len(body) > 8<<20 {
			return nil, storageViolation("object listing response is unreadable or too large")
		}
		var lr listResult
		if err := xml.Unmarshal(body, &lr); err != nil || lr.Name != c.bucket {
			return nil, storageViolation("object listing response is malformed or for another bucket")
		}
		for _, o := range lr.Contents {
			if !strings.HasPrefix(o.Key, prefix) || validateObjectKey(o.Key) != nil || o.Size < 0 {
				return nil, storageViolation("object listing returned a key outside the requested prefix")
			}
			out = append(out, ObjectInfo{Key: o.Key, Size: o.Size})
		}
		if !lr.IsTruncated {
			return out, nil
		}
		if lr.NextContinuationToken == "" || lr.NextContinuationToken == token {
			return nil, storageViolation("object listing is truncated without a new continuation token")
		}
		token = lr.NextContinuationToken
	}
}

// GetObject reads one object, failing when it exceeds maxBytes.
func (c *S3ObjectStoreClient) GetObject(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	if err := validateObjectKey(key); err != nil {
		return nil, err
	}
	if !c.inScope(key) {
		return nil, storageViolation("object key is outside the configured object store prefix")
	}
	resp, err := c.do(ctx, http.MethodGet, key, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, objectStoreErr("GetObject", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, objectStoreTransportErr("GetObject")
	}
	if int64(len(data)) > maxBytes {
		return nil, storageViolation("snapshot object exceeds the size bound")
	}
	return data, nil
}

func (c *S3ObjectStoreClient) do(ctx context.Context, method, key string, q url.Values) (*http.Response, error) {
	creds, err := c.creds(ctx)
	if err != nil || creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return nil, storageUnavailable("object-store credentials unavailable")
	}
	path := "/" + uriEncode(c.bucket, false)
	if key != "" {
		path += "/" + uriEncode(key, false)
	}
	u := *c.endpoint
	u.RawPath = path
	u.Path, _ = url.PathUnescape(path)
	u.RawQuery = canonicalQuery(q)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, objectStoreTransportErr(method)
	}
	signV4(req, path, u.RawQuery, creds, c.region, c.now().UTC())
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, objectStoreTransportErr(method)
	}
	return resp, nil
}

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func signV4(req *http.Request, canonPath, canonQuery string, creds ObjectStoreCredentials, region string, t time.Time) {
	amzDate := t.Format("20060102T150405Z")
	day := t.Format("20060102")
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", emptySHA256)
	host := req.URL.Host
	canonHeaders := "host:" + host + "\nx-amz-content-sha256:" + emptySHA256 + "\nx-amz-date:" + amzDate + "\n"
	signed := "host;x-amz-content-sha256;x-amz-date"
	cr := strings.Join([]string{req.Method, canonPath, canonQuery, canonHeaders, signed, emptySHA256}, "\n")
	scope := day + "/" + region + "/s3/aws4_request"
	h := sha256.Sum256([]byte(cr))
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(h[:])
	k := hmacSHA256([]byte("AWS4"+creds.SecretAccessKey), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+creds.AccessKeyID+"/"+scope+
		", SignedHeaders="+signed+", Signature="+sig)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// uriEncode implements the SigV4 URI encoding (RFC 3986 unreserved kept).
func uriEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9', ch == '-', ch == '_', ch == '.', ch == '~':
			b.WriteByte(ch)
		case ch == '/' && !encodeSlash:
			b.WriteByte(ch)
		default:
			b.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(ch)|0x100, 16)[1:]))
		}
	}
	return b.String()
}

func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, uriEncode(k, true)+"="+uriEncode(v, true))
		}
	}
	return strings.Join(parts, "&")
}

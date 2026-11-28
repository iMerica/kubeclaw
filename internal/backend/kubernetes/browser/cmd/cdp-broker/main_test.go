package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/browser"
)

func writeSelfSigned(t *testing.T, dir, cn string, mtime time.Time) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	files := map[string][]byte{
		"tls.crt": certPEM,
		"tls.key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}),
		"ca.crt":  certPEM,
	}
	for name, b := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTLSReloaderPicksUpRotation(t *testing.T) {
	dir := t.TempDir()
	writeSelfSigned(t, dir, "first", time.Now().Add(-time.Minute))
	r := &tlsReloader{certFile: filepath.Join(dir, "tls.crt"), keyFile: filepath.Join(dir, "tls.key"), caFile: filepath.Join(dir, "ca.crt")}
	m1, err := r.current()
	if err != nil {
		t.Fatal(err)
	}
	leaf1, _ := x509.ParseCertificate(m1.cert.Certificate[0])
	writeSelfSigned(t, dir, "second", time.Now())
	m2, err := r.current()
	if err != nil {
		t.Fatal(err)
	}
	leaf2, _ := x509.ParseCertificate(m2.cert.Certificate[0])
	if leaf1.Subject.CommonName != "first" || leaf2.Subject.CommonName != "second" {
		t.Fatalf("rotation not picked up: %s -> %s", leaf1.Subject.CommonName, leaf2.Subject.CommonName)
	}
}

func TestTLSReloaderFailsClosedWithoutMaterial(t *testing.T) {
	dir := t.TempDir()
	r := &tlsReloader{certFile: filepath.Join(dir, "tls.crt"), keyFile: filepath.Join(dir, "tls.key"), caFile: filepath.Join(dir, "ca.crt")}
	if _, err := r.current(); err == nil {
		t.Fatal("expected error without TLS material")
	}
}

func TestValidateFlagsFailClosed(t *testing.T) {
	ok := browser.BrokerPolicy{SessionID: "s", BrowserContextID: "bc", AllowedHosts: []string{"h:9443"},
		Auth: browser.SessionAuth{CapabilitySHA256: strings.Repeat("a", 64)}}
	if err := validateFlags(true, 0, "", ok); err != nil {
		t.Fatalf("capability over plain HTTP should be accepted: %v", err)
	}
	noCap := ok
	noCap.Auth = browser.SessionAuth{AllowedSPIFFEID: "spiffe://x/y"}
	if err := validateFlags(true, 0, "", noCap); err == nil {
		t.Fatal("plain HTTP without capability accepted")
	}
	if err := validateFlags(true, 0, "/tls", noCap); err != nil {
		t.Fatalf("mTLS SPIFFE mode refused: %v", err)
	}
	if err := validateFlags(false, 0, "", ok); err == nil {
		t.Fatal("--require-auth=false accepted")
	}
	if err := validateFlags(true, 1, "", ok); err == nil {
		t.Fatal("positional args accepted")
	}
}

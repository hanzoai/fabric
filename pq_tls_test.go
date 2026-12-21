// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package fabric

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
	"testing"
	"time"
)

func writeBundle(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("stub-"+name), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func makeSelfSignedCA(t *testing.T, cn string) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestSystemCertPool_DualTrustPublicAndPQCAsEvenWithSSLCertDirOverride(t *testing.T) {
	pubCA, pubPEM := makeSelfSignedCA(t, "Mock Public Root CA")
	pqCA, pqPEM := makeSelfSignedCA(t, "Mock Hanzo PQ CA")
	dirCA, dirPEM := makeSelfSignedCA(t, "Mock Hanzo PQ Dir CA")

	pubBundle := filepath.Join(t.TempDir(), "ca-certificates.crt")
	if err := os.WriteFile(pubBundle, pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pqCAFile := filepath.Join(t.TempDir(), "hanzo-pq.crt")
	if err := os.WriteFile(pqCAFile, pqPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pqCADir := t.TempDir()
	if err := os.WriteFile(filepath.Join(pqCADir, "extra-pq.pem"), dirPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	prevBundles := osPublicCABundleFiles
	osPublicCABundleFiles = []string{pubBundle}
	t.Cleanup(func() { osPublicCABundleFiles = prevBundles })

	// Simulate the live K8s bug where SSL_CERT_DIR points ONLY to a custom PQ CA
	// directory (which causes x509.SystemCertPool on Linux to drop public roots).
	t.Setenv("SSL_CERT_DIR", pqCADir)
	t.Setenv(envHanzoPQTLSCA, pqCAFile)
	t.Setenv(envHanzoPQCADir, pqCADir)
	t.Cleanup(SetDefaultPQTLSPathForTest(filepath.Join(t.TempDir(), "absent")))

	pool, err := SystemCertPool()
	if err != nil {
		t.Fatalf("SystemCertPool: %v", err)
	}
	for _, tc := range []struct {
		name string
		cert *x509.Certificate
	}{
		{"OS public root CA", pubCA},
		{"HANZO_PQ_TLS_CA", pqCA},
		{"HANZO_PQ_CA_DIR", dirCA},
	} {
		if _, err := tc.cert.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
			t.Errorf("SystemCertPool failed to trust %s: %v", tc.name, err)
		}
	}
}

func TestResolvePQTLSFiles_AutoLoadsDefaultDir(t *testing.T) {
	dir := t.TempDir()
	writeBundle(t, dir, "tls.crt", "tls.key", "ca.crt")
	t.Cleanup(SetDefaultPQTLSPathForTest(dir))
	t.Setenv(envHanzoZAPTLSCert, "")
	t.Setenv(envHanzoZAPTLSKey, "")
	t.Setenv(envHanzoZAPTLSCA, "")
	t.Setenv(envHanzoZAPTLSServerName, "")
	t.Setenv(envHanzoPQTLSDir, "")

	got, err := ResolvePQTLSFiles(PQTLSFiles{})
	if err != nil {
		t.Fatalf("ResolvePQTLSFiles: %v", err)
	}
	if got.CertFile != filepath.Join(dir, "tls.crt") ||
		got.KeyFile != filepath.Join(dir, "tls.key") ||
		got.CAFile != filepath.Join(dir, "ca.crt") {
		t.Fatalf("got %+v, want files under %s", got, dir)
	}
}

func TestResolvePQTLSFiles_AbsentDefaultDirReturnsEmpty(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	t.Cleanup(SetDefaultPQTLSPathForTest(missing))
	t.Setenv(envHanzoZAPTLSCert, "")
	t.Setenv(envHanzoZAPTLSKey, "")
	t.Setenv(envHanzoZAPTLSCA, "")
	t.Setenv(envHanzoPQTLSDir, "")

	got, err := ResolvePQTLSFiles(PQTLSFiles{})
	if err != nil {
		t.Fatalf("absent default dir must not error, got: %v", err)
	}
	if got.CertFile != "" || got.KeyFile != "" || got.CAFile != "" {
		t.Fatalf("expected empty paths for absent default dir, got %+v", got)
	}
}

func TestResolvePQTLSFiles_Precedence(t *testing.T) {
	defDir := t.TempDir()
	writeBundle(t, defDir, "tls.crt", "tls.key", "ca.crt")
	envDir := t.TempDir()
	writeBundle(t, envDir, "tls.crt", "tls.key", "ca.crt")
	t.Cleanup(SetDefaultPQTLSPathForTest(defDir))

	t.Setenv(envHanzoZAPTLSCert, "")
	t.Setenv(envHanzoZAPTLSKey, "")
	t.Setenv(envHanzoZAPTLSCA, "")
	t.Setenv(envHanzoPQTLSDir, envDir)

	got, err := ResolvePQTLSFiles(PQTLSFiles{})
	if err != nil {
		t.Fatalf("ResolvePQTLSFiles(HANZO_PQ_TLS_DIR): %v", err)
	}
	if got.CertFile != filepath.Join(envDir, "tls.crt") || got.CAFile != filepath.Join(envDir, "ca.crt") {
		t.Fatalf("HANZO_PQ_TLS_DIR must override default dir, got %+v", got)
	}

	t.Setenv(envHanzoZAPTLSCert, "/env/c.crt")
	t.Setenv(envHanzoZAPTLSKey, "/env/c.key")
	t.Setenv(envHanzoZAPTLSCA, "/env/ca.crt")
	t.Setenv(envHanzoZAPTLSServerName, "custom.internal")
	got, err = ResolvePQTLSFiles(PQTLSFiles{})
	if err != nil {
		t.Fatalf("ResolvePQTLSFiles(HANZO_ZAP_TLS_*): %v", err)
	}
	if got.CertFile != "/env/c.crt" || got.KeyFile != "/env/c.key" || got.CAFile != "/env/ca.crt" || got.ServerName != "custom.internal" {
		t.Fatalf("HANZO_ZAP_TLS_* must override dir, got %+v", got)
	}

	got, err = ResolvePQTLSFiles(PQTLSFiles{
		CertFile:   "/svc/c.crt",
		KeyFile:    "/svc/c.key",
		CAFile:     "/svc/ca.crt",
		ServerName: "svc.internal",
	})
	if err != nil {
		t.Fatalf("ResolvePQTLSFiles(explicit): %v", err)
	}
	if got.CertFile != "/svc/c.crt" || got.KeyFile != "/svc/c.key" || got.CAFile != "/svc/ca.crt" || got.ServerName != "svc.internal" {
		t.Fatalf("explicit opts must win, got %+v", got)
	}
}

func TestResolvePQTLSFiles_PartialKeypairFailsClosed(t *testing.T) {
	defDir := t.TempDir()
	writeBundle(t, defDir, "tls.crt")
	t.Cleanup(SetDefaultPQTLSPathForTest(defDir))
	t.Setenv(envHanzoZAPTLSCert, "")
	t.Setenv(envHanzoZAPTLSKey, "")
	t.Setenv(envHanzoZAPTLSCA, "")
	t.Setenv(envHanzoPQTLSDir, "")

	if _, err := ResolvePQTLSFiles(PQTLSFiles{}); err == nil {
		t.Fatal("partial bundle in default dir must fail closed")
	}

	writeBundle(t, defDir, "tls.key", "ca.crt")
	t.Setenv(envHanzoZAPTLSCert, "/only/cert.crt")
	if _, err := ResolvePQTLSFiles(PQTLSFiles{}); err == nil {
		t.Fatal("explicit cert without key must fail closed")
	}
}

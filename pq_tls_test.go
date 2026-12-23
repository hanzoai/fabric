// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package fabric

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func makeLoopbackMLDSACert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, pool
}

func assertStrictPQTLSConfig(t *testing.T, cfg *tls.Config, wantCurves []tls.CurveID) {
	t.Helper()
	if cfg == nil {
		t.Fatal("expected non-nil *tls.Config")
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = 0x%x, want 0x%x (TLS 1.3)", cfg.MinVersion, tls.VersionTLS13)
	}
	if cfg.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("MaxVersion = 0x%x, want 0x%x (TLS 1.3)", cfg.MaxVersion, tls.VersionTLS13)
	}
	if cfg.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must be false")
	}
	if !slices.Equal(cfg.CurvePreferences, wantCurves) {
		t.Fatalf("CurvePreferences = %v, want %v", cfg.CurvePreferences, wantCurves)
	}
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

// rfc5246MaxVersion is the wire version for TLS 1.2 (RFC 5246), used solely
// to verify that fabric rejects legacy TLS 1.2 servers.
const rfc5246MaxVersion uint16 = 0x0303

func TestNewAndEnforcePQTLSConfig(t *testing.T) {
	wantDefault := []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}

	assertStrictPQTLSConfig(t, NewPQTLSConfig(nil), wantDefault)
	assertStrictPQTLSConfig(t, EnforcePQTLS(nil), wantDefault)
	assertStrictPQTLSConfig(t, NewPurePQTLSConfig(nil), PurePQCurves())

	downgraded := &tls.Config{
		MinVersion:         rfc5246MaxVersion,
		MaxVersion:         rfc5246MaxVersion,
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
		ServerName:         "zt-api.hanzo.ai",
	}
	EnforcePQTLS(downgraded)
	assertStrictPQTLSConfig(t, downgraded, wantDefault)
	if downgraded.ServerName != "zt-api.hanzo.ai" {
		t.Fatalf("ServerName lost: got %q", downgraded.ServerName)
	}

	purePQ := &tls.Config{
		MinVersion:       rfc5246MaxVersion,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.CurveP256},
	}
	EnforcePQTLS(purePQ)
	assertStrictPQTLSConfig(t, purePQ, []tls.CurveID{tls.MLKEM1024})
}

func startTLSServer(t *testing.T, serverCfg *tls.Config, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = serverCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestPQTLS13_HandshakeEnforcement(t *testing.T) {
	cert, roots := makeLoopbackMLDSACert(t)
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("pure_pq_mlkem1024_succeeds", func(t *testing.T) {
		srv := startTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		}, okHandler)
		tr := HTTPTransport(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}})
		resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
		if err != nil {
			t.Fatalf("Pure-PQ MLKEM1024 TLS 1.3 handshake failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.MLKEM1024 {
			t.Fatalf("got TLS version=0x%x curve=%v, want TLS 1.3 + MLKEM1024", resp.TLS.Version, resp.TLS.CurveID)
		}

		pureTr := &http.Transport{TLSClientConfig: NewPurePQTLSConfig(roots)}
		pureResp, err := (&http.Client{Transport: pureTr}).Get(srv.URL)
		if err != nil {
			t.Fatalf("NewPurePQTLSConfig MLKEM1024 TLS 1.3 handshake failed: %v", err)
		}
		_ = pureResp.Body.Close()
		if pureResp.TLS == nil || pureResp.TLS.Version != tls.VersionTLS13 || pureResp.TLS.CurveID != tls.MLKEM1024 {
			t.Fatalf("got TLS version=0x%x curve=%v, want TLS 1.3 + MLKEM1024", pureResp.TLS.Version, pureResp.TLS.CurveID)
		}
	})

	t.Run("hybrid_pq_x25519mlkem768_external_allowed_pure_rejected", func(t *testing.T) {
		srv := startTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		}, okHandler)
		tr := HTTPTransport(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}})
		resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
		if err != nil {
			t.Fatalf("X25519MLKEM768 TLS 1.3 handshake failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.X25519MLKEM768 {
			t.Fatalf("got TLS version=0x%x curve=%v, want TLS 1.3 + X25519MLKEM768", resp.TLS.Version, resp.TLS.CurveID)
		}

		pureTr := &http.Transport{TLSClientConfig: NewPurePQTLSConfig(roots)}
		if pureResp, err := (&http.Client{Transport: pureTr}).Get(srv.URL); err == nil {
			_ = pureResp.Body.Close()
			t.Fatalf("NewPurePQTLSConfig must reject hybrid X25519MLKEM768 (got version=0x%x curve=%v)", pureResp.TLS.Version, pureResp.TLS.CurveID)
		}
	})

	rejectCases := []struct {
		name string
		cfg  *tls.Config
	}{
		{
			name: "tls12_rejected",
			cfg: &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   rfc5246MaxVersion,
				MaxVersion:   rfc5246MaxVersion,
			},
		},
		{
			name: "classical_x25519_rejected",
			cfg: &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
			},
		},
		{
			name: "classical_p256_rejected",
			cfg: &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.CurveP256},
			},
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startTLSServer(t, tc.cfg, okHandler)

			// 1. Direct NewPQTLSConfig client fails closed.
			tr := &http.Transport{TLSClientConfig: NewPQTLSConfig(roots)}
			if resp, err := (&http.Client{Transport: tr}).Get(srv.URL); err == nil {
				_ = resp.Body.Close()
				t.Fatalf("NewPQTLSConfig must fail closed for %s (got version=0x%x curve=%v)", tc.name, resp.TLS.Version, resp.TLS.CurveID)
			}

			// 2. HTTPTransport hardens even a caller base transport attempting TLS 1.2 / classical curves.
			base := &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:            roots,
					MinVersion:         rfc5246MaxVersion,
					InsecureSkipVerify: true,
					CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
				},
			}
			hardened := HTTPTransport(base)
			assertStrictPQTLSConfig(t, hardened.TLSClientConfig, StrictPQCurves())
			if !base.TLSClientConfig.InsecureSkipVerify || base.TLSClientConfig.MinVersion != rfc5246MaxVersion {
				t.Fatal("HTTPTransport must not mutate caller's base transport")
			}
			if resp, err := (&http.Client{Transport: hardened}).Get(srv.URL); err == nil {
				_ = resp.Body.Close()
				t.Fatalf("HTTPTransport must fail closed for %s", tc.name)
			}

			// 3. DefaultTokenSource fails closed against non-PQ / TLS 1.2 IAM endpoints.
			t.Setenv("IAM_CLIENT_ID", "hanzo-fabric-test")
			t.Setenv("IAM_CLIENT_SECRET", "sec-pq-test")
			t.Setenv("IAM_URL", srv.URL)
			t.Setenv("IAM_TOKEN_URL", "")
			src := DefaultTokenSource(roots)
			if _, err := src.Token(); err == nil {
				t.Fatalf("DefaultTokenSource must fail closed for %s", tc.name)
			}

			// 4. Open fails closed against non-PQ / TLS 1.2 ZT controllers.
			if _, err := Open(srv.URL, src, roots); err == nil {
				t.Fatalf("Open must fail closed for %s", tc.name)
			}
		})
	}
}

func TestDefaultTokenSource_SucceedsOverPurePQTLS13(t *testing.T) {
	cert, roots := makeLoopbackMLDSACert(t)
	var negotiated tls.ConnectionState
	srv := startTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			negotiated = *r.TLS
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-pure-pq-tls13",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))

	t.Setenv("IAM_CLIENT_ID", "hanzo-fabric-pq")
	t.Setenv("IAM_CLIENT_SECRET", "sec-pq")
	t.Setenv("IAM_URL", srv.URL)
	t.Setenv("IAM_TOKEN_URL", "")

	tok, err := DefaultTokenSource(roots).Token()
	if err != nil {
		t.Fatalf("DefaultTokenSource over Pure-PQ TLS 1.3 failed: %v", err)
	}
	if tok.AccessToken != "tok-pure-pq-tls13" {
		t.Fatalf("AccessToken = %q, want tok-pure-pq-tls13", tok.AccessToken)
	}
	if negotiated.Version != tls.VersionTLS13 || negotiated.CurveID != tls.MLKEM1024 {
		t.Fatalf("server negotiated version=0x%x curve=%v, want TLS 1.3 + MLKEM1024", negotiated.Version, negotiated.CurveID)
	}
}

// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package fabric

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PurePQCurves returns the pure post-quantum key exchange group permitted on
// all Hanzo-to-Hanzo TLS 1.3 connections: ML-KEM-1024 (FIPS 203) only, with
// zero hybrid or classical fallback.
func PurePQCurves() []tls.CurveID {
	return []tls.CurveID{tls.MLKEM1024}
}

// StrictPQCurves returns the post-quantum key exchange groups permitted on
// external Cloudflare-fronted HTTPS endpoints (e.g. zt-api.hanzo.ai, hanzo.id).
// Pure ML-KEM-1024 (FIPS 203) is preferred; X25519MLKEM768 is permitted strictly
// at external edges that do not yet accept pure ML-KEM-1024. Classical-only
// curves (X25519, P-256, P-384, P-521) are never offered or accepted.
func StrictPQCurves() []tls.CurveID {
	return []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}
}

func isStrictPQCurve(c tls.CurveID) bool {
	return c == tls.MLKEM1024 || c == tls.X25519MLKEM768
}

// NewPurePQTLSConfig returns a pure ML-KEM-1024 TLS 1.3-only *tls.Config
// trusting roots for Hanzo-to-Hanzo mesh connections. TLS 1.2 and lower,
// hybrid X25519MLKEM768, and classical curves are all rejected, and
// InsecureSkipVerify is false.
func NewPurePQTLSConfig(roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: PurePQCurves(),
	}
}

// NewPQTLSConfig returns a strict post-quantum TLS 1.3-only *tls.Config
// trusting roots for external Cloudflare-fronted HTTPS endpoints. TLS 1.2 and
// lower are disallowed, InsecureSkipVerify is false, and only StrictPQCurves()
// are permitted.
func NewPQTLSConfig(roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: StrictPQCurves(),
	}
}

// EnforcePQTLS enforces strict post-quantum TLS 1.3-only policy on cfg in
// place (allocating a new config when cfg is nil) and returns it:
//   - MinVersion and MaxVersion are pinned to tls.VersionTLS13.
//   - InsecureSkipVerify is forced to false.
//   - CurvePreferences is restricted exclusively to PQ groups; if cfg already
//     lists a non-empty subset of StrictPQCurves() (e.g. MLKEM1024-only), that
//     filtered PQ subset is preserved; otherwise StrictPQCurves() is set.
func EnforcePQTLS(cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return NewPQTLSConfig(nil)
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.InsecureSkipVerify = false
	filtered := make([]tls.CurveID, 0, len(cfg.CurvePreferences))
	for _, c := range cfg.CurvePreferences {
		if isStrictPQCurve(c) {
			filtered = append(filtered, c)
		}
	}
	if len(filtered) > 0 {
		cfg.CurvePreferences = filtered
	} else {
		cfg.CurvePreferences = StrictPQCurves()
	}
	return cfg
}

const (
	// DefaultPQTLSPath is the canonical directory holding a workload's Pure-PQ
	// mTLS 1.3 bundle ({tls.crt, tls.key, ca.crt}) across Hanzo services.
	DefaultPQTLSPath = "/etc/hanzo/pq-zap-tls"

	// DefaultPQCADir is the canonical directory where container images or
	// DaemonSets mount Hanzo's custom Pure-PQ root CAs.
	DefaultPQCADir = "/etc/ssl/hanzo-pq-ca"

	// DefaultPQTLSServerName is the canonical TLS ServerName verified on peer
	// ML-DSA-65 mesh certificates when no explicit override is set.
	DefaultPQTLSServerName = MeshInternalSNI

	envHanzoZAPTLSCert       = "HANZO_ZAP_TLS_CERT"
	envHanzoZAPTLSKey        = "HANZO_ZAP_TLS_KEY"
	envHanzoZAPTLSCA         = "HANZO_ZAP_TLS_CA"
	envHanzoZAPTLSServerName = "HANZO_ZAP_TLS_SERVER_NAME"
	envHanzoPQTLSDir         = "HANZO_PQ_TLS_DIR"
	envHanzoPQTLSCA          = "HANZO_PQ_TLS_CA"
	envHanzoPQCADir          = "HANZO_PQ_CA_DIR"
)

// osPublicCABundleFiles lists standard Linux/Unix public root CA bundles
// (Mozilla / Google Trust Services / Let's Encrypt). Reading these explicitly
// alongside x509.SystemCertPool guarantees public endpoints like
// https://zt-api.hanzo.ai remain trusted even when SSL_CERT_DIR or
// SSL_CERT_FILE is overridden to a custom internal CA directory.
var osPublicCABundleFiles = []string{
	"/etc/ssl/certs/ca-certificates.crt", // Debian / Ubuntu / Alpine / distroless
	"/etc/pki/tls/certs/ca-bundle.crt",   // RHEL / Fedora / Rocky
	"/etc/ssl/ca-bundle.pem",             // SUSE
	"/etc/ssl/cert.pem",                  // macOS / BSD / Alpine
}

var (
	defaultPQTLSPath = DefaultPQTLSPath
	defaultPQCADir   = DefaultPQCADir
)

// SetDefaultPQTLSPathForTest overrides the canonical default PQ TLS directory
// for the duration of a test and returns a restore function.
func SetDefaultPQTLSPathForTest(dir string) func() {
	prev := defaultPQTLSPath
	defaultPQTLSPath = dir
	return func() { defaultPQTLSPath = prev }
}

// PQTLSFiles describes resolved Pure-PQ mTLS 1.3 bundle file paths.
type PQTLSFiles struct {
	CertFile   string
	KeyFile    string
	CAFile     string
	ServerName string
}

// ResolvePQTLSFiles resolves Pure-PQ mTLS 1.3 bundle paths with deterministic
// precedence (highest to lowest):
//  1. Explicit fields in opts.
//  2. Generic env vars (HANZO_ZAP_TLS_CERT, HANZO_ZAP_TLS_KEY, HANZO_ZAP_TLS_CA,
//     HANZO_ZAP_TLS_SERVER_NAME).
//  3. Explicit HANZO_PQ_TLS_DIR/{tls.crt, tls.key, ca.crt} when files exist.
//  4. Canonical zero-config default DefaultPQTLSPath (/etc/hanzo/pq-zap-tls).
func ResolvePQTLSFiles(opts PQTLSFiles) (PQTLSFiles, error) {
	return resolvePQTLSFiles(opts, os.Getenv, defaultPQTLSPath)
}

func resolvePQTLSFiles(opts PQTLSFiles, lookup func(string) string, defaultDir string) (PQTLSFiles, error) {
	get := func(k string) string {
		if lookup == nil {
			return ""
		}
		return strings.TrimSpace(lookup(k))
	}

	out := PQTLSFiles{
		CertFile:   strings.TrimSpace(opts.CertFile),
		KeyFile:    strings.TrimSpace(opts.KeyFile),
		CAFile:     strings.TrimSpace(opts.CAFile),
		ServerName: strings.TrimSpace(opts.ServerName),
	}
	if out.CertFile == "" {
		out.CertFile = get(envHanzoZAPTLSCert)
	}
	if out.KeyFile == "" {
		out.KeyFile = get(envHanzoZAPTLSKey)
	}
	if out.CAFile == "" {
		out.CAFile = get(envHanzoZAPTLSCA)
	}
	if out.ServerName == "" {
		out.ServerName = get(envHanzoZAPTLSServerName)
	}

	envDir := get(envHanzoPQTLSDir)
	if envDir != "" {
		if err := fillPQTLSFromDir(&out, envDir, false); err != nil {
			return PQTLSFiles{}, err
		}
	} else if out.CertFile == "" && out.KeyFile == "" && out.CAFile == "" && strings.TrimSpace(defaultDir) != "" {
		if err := fillPQTLSFromDir(&out, defaultDir, true); err != nil {
			return PQTLSFiles{}, err
		}
	}

	if (out.CertFile == "") != (out.KeyFile == "") {
		return PQTLSFiles{}, fmt.Errorf("pq-tls: partial client keypair config (cert=%t key=%t)", out.CertFile != "", out.KeyFile != "")
	}
	return out, nil
}

func fillPQTLSFromDir(out *PQTLSFiles, dir string, failOnPartialKeypair bool) error {
	if out.CAFile == "" {
		p := filepath.Join(dir, "ca.crt")
		if _, err := os.Stat(p); err == nil {
			out.CAFile = p
		}
	}
	if out.CertFile == "" && out.KeyFile == "" {
		c := filepath.Join(dir, "tls.crt")
		k := filepath.Join(dir, "tls.key")
		_, cErr := os.Stat(c)
		_, kErr := os.Stat(k)
		switch {
		case cErr == nil && kErr == nil:
			out.CertFile, out.KeyFile = c, k
		case failOnPartialKeypair && ((cErr == nil) != (kErr == nil)):
			return fmt.Errorf("pq-tls: partial bundle in %s (tls.crt=%t tls.key=%t)", dir, cErr == nil, kErr == nil)
		case failOnPartialKeypair && cErr != nil && !errors.Is(cErr, os.ErrNotExist):
			return fmt.Errorf("pq-tls: stat %s: %w", c, cErr)
		case failOnPartialKeypair && kErr != nil && !errors.Is(kErr, os.ErrNotExist):
			return fmt.Errorf("pq-tls: stat %s: %w", k, kErr)
		}
	}
	return nil
}

func appendPEMFile(pool *x509.CertPool, path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	if pemBytes, err := os.ReadFile(path); err == nil && len(pemBytes) > 0 {
		pool.AppendCertsFromPEM(pemBytes)
	}
}

func appendPEMDir(pool *x509.CertPool, dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if strings.HasSuffix(name, ".crt") || strings.HasSuffix(name, ".pem") {
			appendPEMFile(pool, filepath.Join(dir, e.Name()))
		}
	}
}

// SystemCertPool returns a dual-trust root CA pool containing BOTH:
//  1. System public root CAs (from x509.SystemCertPool AND explicit OS public
//     CA bundle files so overriding SSL_CERT_DIR/SSL_CERT_FILE to a custom CA
//     directory can NEVER strip Mozilla/Google Trust Services roots and break
//     https://zt-api.hanzo.ai), AND
//  2. Optional Hanzo Pure-PQ mesh root CAs from HANZO_PQ_TLS_CA,
//     HANZO_ZAP_TLS_CA / HANZO_PQ_TLS_DIR/ca.crt / DefaultPQTLSPath/ca.crt,
//     and HANZO_PQ_CA_DIR / /etc/ssl/hanzo-pq-ca.
func SystemCertPool() (*x509.CertPool, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}

	// Always retain standard OS public root CA bundles even when SSL_CERT_DIR
	// or SSL_CERT_FILE points solely at a custom internal CA directory.
	for _, bundle := range osPublicCABundleFiles {
		appendPEMFile(roots, bundle)
	}

	// Append optional Hanzo Pure-PQ CA file(s).
	appendPEMFile(roots, os.Getenv(envHanzoPQTLSCA))
	if files, resolveErr := ResolvePQTLSFiles(PQTLSFiles{}); resolveErr == nil && files.CAFile != "" {
		appendPEMFile(roots, files.CAFile)
	}
	caDir := strings.TrimSpace(os.Getenv(envHanzoPQCADir))
	if caDir == "" {
		caDir = defaultPQCADir
	}
	appendPEMDir(roots, caDir)
	return roots, nil
}

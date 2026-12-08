package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/cedar2025/xboard-node/internal/config"
)

// generateSelfSignedPair returns a fresh self-signed certificate and matching
// private key in PEM form, suitable for storing as a libdns/certmagic site
// resource in tests.
func generateSelfSignedPair(t *testing.T, domain string) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return
}

// TestLoadPEMFromStorage_RestartScenario simulates the warm-restart bug fix:
// certmagic.ObtainCertSync returns nil without firing cert_obtained when a
// valid cert already exists in storage. The manager must still populate its
// in-memory PEM cache by reading storage explicitly.
func TestLoadPEMFromStorage_RestartScenario(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "example.test"
	const issuerKey = "test-issuer"

	certPEM, keyPEM := generateSelfSignedPair(t, domain)

	ctx := context.Background()
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certPEM); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyPEM); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	if m.HasCert() {
		t.Fatal("manager should start with no cert in memory")
	}

	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain); err != nil {
		t.Fatalf("loadPEMFromStorage: %v", err)
	}
	if !m.HasCert() {
		t.Fatal("expected HasCert() == true after explicit load")
	}
	got := m.TLSCert()
	if string(got.CertPEM) != string(certPEM) {
		t.Errorf("certPEM mismatch")
	}
	if string(got.KeyPEM) != string(keyPEM) {
		t.Errorf("keyPEM mismatch")
	}
}

// TestLoadPEMFromStorage_RenewalRefresh confirms that calling load a second
// time with newer bytes on disk swaps the in-memory cache atomically — this
// is the renewal hot-reload path triggered from the cert_obtained event.
func TestLoadPEMFromStorage_RenewalRefresh(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "example.test"
	const issuerKey = "test-issuer"
	ctx := context.Background()

	certV1, keyV1 := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certV1); err != nil {
		t.Fatalf("seed v1 cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyV1); err != nil {
		t.Fatalf("seed v1 key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain); err != nil {
		t.Fatalf("initial load: %v", err)
	}

	certV2, keyV2 := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certV2); err != nil {
		t.Fatalf("seed v2 cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyV2); err != nil {
		t.Fatalf("seed v2 key: %v", err)
	}

	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain); err != nil {
		t.Fatalf("refresh load: %v", err)
	}
	got := m.TLSCert()
	if string(got.CertPEM) != string(certV2) {
		t.Error("expected v2 cert after refresh")
	}
	if string(got.KeyPEM) != string(keyV2) {
		t.Error("expected v2 key after refresh")
	}
}

// TestLoadPEMFromStorage_MissingFiles ensures we surface a clear error when
// storage doesn't have the expected keys (defensive — should not happen in
// practice because ObtainCertSync guarantees presence on success).
func TestLoadPEMFromStorage_MissingFiles(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	m := NewManager(config.CertConfig{})
	err := m.loadPEMFromStorage(context.Background(), storage, "test-issuer", "example.test")
	if err == nil {
		t.Fatal("expected error when storage is empty")
	}
}

// TestLoadPEMFromStorage_RejectsMismatchedPair guards against silently loading
// a cert and key that do not pair (e.g. partial write or external tampering).
func TestLoadPEMFromStorage_RejectsMismatchedPair(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "example.test"
	const issuerKey = "test-issuer"
	ctx := context.Background()

	certA, _ := generateSelfSignedPair(t, domain)
	_, keyB := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certA); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyB); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain)
	if err == nil {
		t.Fatal("expected error for mismatched cert/key pair")
	}
	if m.HasCert() {
		t.Error("manager should not store invalid pair")
	}
	_ = filepath.Join(dir, "stub")
}

// TestACMEFingerprint covers the config-equality logic that decides whether
// Reconfigure must tear down a running certmagic instance.
func TestACMEFingerprint(t *testing.T) {
	base := config.CertConfig{
		CertMode:    "dns",
		Domain:      "a.example.com",
		Email:       "ops@example.com",
		DNSProvider: "cloudflare",
		DNSEnv:      map[string]string{"CLOUDFLARE_API_TOKEN": "tok"},
	}

	cases := []struct {
		name    string
		mutate  func(*config.CertConfig)
		differs bool
	}{
		{"same", func(*config.CertConfig) {}, false},
		{"domain", func(c *config.CertConfig) { c.Domain = "b.example.com" }, true},
		{"mode", func(c *config.CertConfig) { c.CertMode = "http" }, true},
		{"email", func(c *config.CertConfig) { c.Email = "other@example.com" }, true},
		{"provider", func(c *config.CertConfig) { c.DNSProvider = "cf" }, true},
		{"env_value", func(c *config.CertConfig) { c.DNSEnv = map[string]string{"CLOUDFLARE_API_TOKEN": "other"} }, true},
		{"env_key_only", func(c *config.CertConfig) { c.DNSEnv = map[string]string{"OTHER": "tok"} }, true},
	}

	baseFp := acmeFingerprint(base)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			if tc.mutate != nil {
				// deep-copy DNSEnv before mutation to avoid sharing
				cfg.DNSEnv = map[string]string{}
				for k, v := range base.DNSEnv {
					cfg.DNSEnv[k] = v
				}
				tc.mutate(&cfg)
			}
			got := acmeFingerprint(cfg)
			if (got != baseFp) != tc.differs {
				t.Errorf("differs=%v but got==base=%v", tc.differs, got == baseFp)
			}
		})
	}
}

// TestACMEFingerprintEnvOrderStable ensures map iteration order does not
// affect the fingerprint (must be sorted internally).
func TestACMEFingerprintEnvOrderStable(t *testing.T) {
	a := config.CertConfig{
		CertMode: "dns", Domain: "x", DNSProvider: "p",
		DNSEnv: map[string]string{"A": "1", "B": "2", "C": "3"},
	}
	b := config.CertConfig{
		CertMode: "dns", Domain: "x", DNSProvider: "p",
		DNSEnv: map[string]string{"C": "3", "A": "1", "B": "2"},
	}
	if acmeFingerprint(a) != acmeFingerprint(b) {
		t.Fatal("fingerprint not order-independent")
	}
}

func TestReconfigureToNoneClearsMaterialAndReportsChanged(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(config.CertConfig{
		CertMode: "self",
		Domain:   "example.com",
		CertDir:  dir,
	})
	ctx := context.Background()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("Start self: %v", err)
	}
	if !mgr.HasCert() {
		t.Fatal("expected cert after Start(self)")
	}

	changed, err := mgr.Reconfigure(ctx, config.CertConfig{
		CertMode: "none",
		CertDir:  dir,
	})
	if err != nil {
		t.Fatalf("Reconfigure none: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true when switching from self to none")
	}
	if mgr.HasCert() {
		t.Fatal("expected cert material to be cleared when switching to none")
	}
}

func TestSelfSignedRegeneratesOnDomainChange(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(config.CertConfig{
		CertMode: "self",
		Domain:   "first.example.com",
		CertDir:  dir,
	})
	ctx := context.Background()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("Start self: %v", err)
	}
	firstTLS := mgr.TLSCert()

	changed, err := mgr.Reconfigure(ctx, config.CertConfig{
		CertMode: "self",
		Domain:   "second.example.com",
		CertDir:  dir,
	})
	if err != nil {
		t.Fatalf("Reconfigure self domain: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true when self-signed domain changes")
	}
	secondTLS := mgr.TLSCert()
	if pemEqual(firstTLS, secondTLS) {
		t.Fatal("expected new self-signed cert for new domain, got reused old cert")
	}
}

func TestReconfigureFailurePreservesActiveMaterial(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(config.CertConfig{
		CertMode: "self",
		Domain:   "keep.example.com",
		CertDir:  dir,
	})
	ctx := context.Background()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("Start self: %v", err)
	}
	origTLS := mgr.TLSCert()

	// Simulate active ACME state that gets torn down before failing Reconfigure.
	mgr.mu.Lock()
	mgr.acmeStarted = true
	mgr.acmeFingerprint = "old-fp"
	mgr.mu.Unlock()

	changed, err := mgr.Reconfigure(ctx, config.CertConfig{
		CertMode: "file",
		CertFile: filepath.Join(dir, "missing.crt"),
		KeyFile:  filepath.Join(dir, "missing.key"),
		CertDir:  dir,
	})
	if err == nil {
		t.Fatal("expected error for missing cert file")
	}
	if changed {
		t.Fatal("expected changed=false on failed reconfigure")
	}
	if !mgr.HasCert() || !pemEqual(origTLS, mgr.TLSCert()) {
		t.Fatal("expected active cert material to be preserved after failed reconfigure")
	}
}

func TestACMEFingerprintIncludesHTTPPort(t *testing.T) {
	a := config.CertConfig{CertMode: "http", Domain: "a.example.com", HTTPPort: 80}
	b := config.CertConfig{CertMode: "http", Domain: "a.example.com", HTTPPort: 0}
	c := config.CertConfig{CertMode: "http", Domain: "a.example.com", HTTPPort: 8080}
	if acmeFingerprint(a) != acmeFingerprint(b) {
		t.Fatal("HTTPPort 0 and 80 should normalize to identical fingerprint")
	}
	if acmeFingerprint(a) == acmeFingerprint(c) {
		t.Fatal("different HTTPPort must produce different acmeFingerprint")
	}
}

func TestLoadPEMFromStorage_IDNDomain(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const issuerKey = "test-issuer"
	const idnDomain = "münchen.de"
	const asciiDomain = "xn--mnchen-3ya.de"
	ctx := context.Background()

	certPEM, keyPEM := generateSelfSignedPair(t, asciiDomain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, asciiDomain), certPEM); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, asciiDomain), keyPEM); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, " "+idnDomain+" "); err != nil {
		t.Fatalf("loadPEMFromStorage(IDN): %v", err)
	}
	if !m.HasCert() {
		t.Fatal("expected cert loaded for IDN domain")
	}
}

func TestSharedACMEStorageSyncDetectsPeerRenewal(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const issuerKey = "test-issuer"
	const domain = "shared.example.com"
	ctx := context.Background()

	cert1, key1 := generateSelfSignedPair(t, domain)
	cert2, key2 := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), cert1); err != nil {
		t.Fatalf("seed cert1: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), key1); err != nil {
		t.Fatalf("seed key1: %v", err)
	}

	m := NewManager(config.CertConfig{ACMEStorageDir: dir, Domain: domain})
	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain); err != nil {
		t.Fatalf("initial load: %v", err)
	}
	m.mu.Lock()
	m.acmeStarted = true
	m.acmeStorageRef = storage
	m.acmeIssuerKey = issuerKey
	m.acmeDomain = domain
	m.mu.Unlock()

	if m.CertRenewed() {
		t.Fatal("expected CertRenewed=false when storage matches current material")
	}

	// Peer node renews cert in shared storage.
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), cert2); err != nil {
		t.Fatalf("store cert2: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), key2); err != nil {
		t.Fatalf("store key2: %v", err)
	}

	// Reset sync timestamp to bypass throttle in test.
	m.mu.Lock()
	m.lastStorageSync = time.Time{}
	m.mu.Unlock()

	if !m.CertRenewed() {
		t.Fatal("expected CertRenewed=true after peer node updated shared storage")
	}
	if string(m.TLSCert().CertPEM) != string(cert2) {
		t.Fatal("expected Manager to load renewed cert from shared storage")
	}
}

func seedACMEStorage(t *testing.T, storageDir, domain string) (certPEM, keyPEM []byte, issuerKey string) {
	t.Helper()
	normDomain := normalizeACMEDomain(domain)
	issuerKey = (&certmagic.ACMEIssuer{
		CA: certmagic.LetsEncryptProductionCA,
	}).IssuerKey()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: normDomain},
		DNSNames:     []string{normDomain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	metaBytes, err := json.Marshal(struct {
		SANs []string `json:"sans"`
	}{SANs: []string{normDomain}})
	if err != nil {
		t.Fatalf("marshal meta: %v", err)
	}

	storage := &certmagic.FileStorage{Path: storageDir}
	ctx := context.Background()
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, normDomain), certPEM); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, normDomain), keyPEM); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteMeta(issuerKey, normDomain), metaBytes); err != nil {
		t.Fatalf("seed meta: %v", err)
	}
	return certPEM, keyPEM, issuerKey
}

// Regression test for Bug 1: self-signed v3 leaf certs without BasicConstraintsValid
// or KeyUsageCertSign must be reusable across restarts, while CA-signed certs are rejected.
func TestSelfSignedCertReusedAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	const domain = "reuse.example.com"
	ctx := context.Background()

	mgr1 := NewManager(config.CertConfig{
		CertMode: "self",
		Domain:   domain,
		CertDir:  dir,
	})
	if err := mgr1.Start(ctx); err != nil {
		t.Fatalf("mgr1.Start: %v", err)
	}
	firstTLS := mgr1.TLSCert()

	block, _ := pem.Decode(firstTLS.CertPEM)
	if block == nil {
		t.Fatal("failed to decode generated cert PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse generated cert: %v", err)
	}
	if leaf.BasicConstraintsValid || (leaf.KeyUsage&x509.KeyUsageCertSign) != 0 {
		t.Fatalf("expected v3 leaf cert without CA constraints/KeyUsageCertSign")
	}

	mgr2 := NewManager(config.CertConfig{
		CertMode: "self",
		Domain:   domain,
		CertDir:  dir,
	})
	if err := mgr2.Start(ctx); err != nil {
		t.Fatalf("mgr2.Start: %v", err)
	}
	secondTLS := mgr2.TLSCert()
	if !pemEqual(firstTLS, secondTLS) {
		t.Fatal("expected persisted self-signed cert to be reused on restart")
	}
}

func TestIsReusableSelfSignedPEM_RejectsNonSelfSigned(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "leaf.example.com"},
		DNSNames:     []string{"leaf.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})

	if isReusableSelfSignedPEM(leafPEM, leafKeyPEM, "leaf.example.com", time.Now()) {
		t.Fatal("expected CA-signed cert to be rejected by isReusableSelfSignedPEM")
	}
}

// Regression test for Bug 2: cheap validation failures (missing file, bad dns_provider,
// invalid PEM, missing ACME domain) must fail before tearing down running ACME.
func TestReconfigureValidationFailureKeepsACMEAlive(t *testing.T) {
	acmeDir := t.TempDir()
	certDir := t.TempDir()
	const domain = "keep-acme.example.com"
	seedACMEStorage(t, acmeDir, domain)

	mgr := NewManager(config.CertConfig{
		CertMode:       "http",
		Domain:         domain,
		ACMEStorageDir: acmeDir,
		CertDir:        certDir,
	})
	t.Cleanup(mgr.Stop)

	ctx := context.Background()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("Start acme: %v", err)
	}
	origTLS := mgr.TLSCert()
	mgr.mu.Lock()
	origGen := mgr.acmeGen
	mgr.mu.Unlock()

	invalidConfigs := []struct {
		name string
		cfg  config.CertConfig
	}{
		{
			name: "missing_file",
			cfg: config.CertConfig{
				CertMode: "file",
				CertFile: filepath.Join(certDir, "missing.crt"),
				KeyFile:  filepath.Join(certDir, "missing.key"),
			},
		},
		{
			name: "invalid_dns_provider",
			cfg: config.CertConfig{
				CertMode:    "dns",
				Domain:      domain,
				DNSProvider: "no-such-provider",
			},
		},
		{
			name: "missing_acme_domain",
			cfg: config.CertConfig{
				CertMode: "http",
				Domain:   "   ",
			},
		},
		{
			name: "invalid_content_pem",
			cfg: config.CertConfig{
				CertMode:    "content",
				CertContent: "not-a-cert",
				KeyContent:  "not-a-key",
			},
		},
		{
			name: "unknown_mode",
			cfg: config.CertConfig{
				CertMode: "bogus",
			},
		},
	}

	for _, tc := range invalidConfigs {
		t.Run(tc.name, func(t *testing.T) {
			changed, err := mgr.Reconfigure(ctx, tc.cfg)
			if err == nil {
				t.Fatalf("expected Reconfigure(%s) to fail", tc.name)
			}
			if changed {
				t.Fatalf("expected changed=false on failed Reconfigure(%s)", tc.name)
			}
			mgr.mu.Lock()
			started := mgr.acmeStarted
			gen := mgr.acmeGen
			mgr.mu.Unlock()
			if !started || gen != origGen {
				t.Fatalf("expected ACME to stay alive without teardown (started=%v gen=%d wantGen=%d)", started, gen, origGen)
			}
			if !pemEqual(origTLS, mgr.TLSCert()) {
				t.Fatal("expected active TLS cert to remain unchanged")
			}
		})
	}
}

// Regression test for Bug 2: when Reconfigure tears down ACME and the new config fails
// Start, rollback restarts ACME for prevCfg so background renewal and sync stay alive.
func TestReconfigureRollbackRestartsPreviousACME(t *testing.T) {
	acmeDir := t.TempDir()
	certDir := t.TempDir()
	const domain = "rollback.example.com"
	seedACMEStorage(t, acmeDir, domain)

	mgr := NewManager(config.CertConfig{
		CertMode:       "http",
		Domain:         domain,
		ACMEStorageDir: acmeDir,
		CertDir:        certDir,
	})
	t.Cleanup(mgr.Stop)

	ctx := context.Background()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("Start acme: %v", err)
	}
	origTLS := mgr.TLSCert()

	// Point new ACMEStorageDir at a regular file so validateConfig passes,
	// tearDownACME runs, and Start fails in os.MkdirAll without hitting network.
	notADir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notADir, []byte("file"), 0o600); err != nil {
		t.Fatalf("write sentinel file: %v", err)
	}

	changed, err := mgr.Reconfigure(ctx, config.CertConfig{
		CertMode:       "http",
		Domain:         "other.example.com",
		ACMEStorageDir: notADir,
		CertDir:        certDir,
	})
	if err == nil {
		t.Fatal("expected Reconfigure to fail when ACMEStorageDir is a file")
	}
	if changed {
		t.Fatal("expected changed=false on failed Reconfigure")
	}

	mgr.mu.Lock()
	started := mgr.acmeStarted
	activeDomain := mgr.acmeDomain
	hasStorage := mgr.acmeStorageRef != nil
	mgr.mu.Unlock()
	if !started || !hasStorage || activeDomain != domain {
		t.Fatalf("expected previous ACME to be restarted on rollback (started=%v hasStorage=%v domain=%q)", started, hasStorage, activeDomain)
	}
	if !pemEqual(origTLS, mgr.TLSCert()) {
		t.Fatal("expected original TLS cert to be preserved after rollback")
	}

	// Also verify rollback preserves oldMat if restarting previous ACME fails.
	badCtx, cancel := context.WithCancel(context.Background())
	cancel()
	changed, err = mgr.Reconfigure(badCtx, config.CertConfig{
		CertMode:       "http",
		Domain:         "other.example.com",
		ACMEStorageDir: acmeDir,
		CertDir:        certDir,
	})
	if err == nil {
		t.Fatal("expected Reconfigure to fail with cancelled context")
	}
	if changed {
		t.Fatal("expected changed=false on cancelled Reconfigure")
	}
	if !pemEqual(origTLS, mgr.TLSCert()) {
		t.Fatal("expected original TLS cert to be preserved when rollback ACME restart fails")
	}
}

// Regression test for Bug 2: tearDownACME must reset m.renewed to false.
func TestTearDownACMEResetsRenewed(t *testing.T) {
	m := NewManager(config.CertConfig{})
	m.renewed.Store(true)
	m.tearDownACME()
	if m.renewed.Load() {
		t.Fatal("expected tearDownACME to reset renewed flag")
	}
	if m.CertRenewed() {
		t.Fatal("expected CertRenewed() == false after tearDownACME")
	}
}

// Regression test for Bug 3: IDN domains normalize to punycode in acmeFingerprint and startACME.
func TestACMEIDNPunycodeNormalization(t *testing.T) {
	const idn = "münchen.de"
	const upperIDN = " MÜNCHEN.DE "
	const puny = "xn--mnchen-3ya.de"

	fpIDN := acmeFingerprint(config.CertConfig{CertMode: "http", Domain: idn})
	fpUpper := acmeFingerprint(config.CertConfig{CertMode: "http", Domain: upperIDN})
	fpPuny := acmeFingerprint(config.CertConfig{CertMode: "http", Domain: puny})
	if fpIDN != fpUpper || fpIDN != fpPuny {
		t.Fatalf("expected identical fingerprints for IDN variants, got %q, %q, %q", fpIDN, fpUpper, fpPuny)
	}

	fpWildIDN := acmeFingerprint(config.CertConfig{CertMode: "dns", Domain: "*." + idn, DNSProvider: "cloudflare"})
	fpWildPuny := acmeFingerprint(config.CertConfig{CertMode: "dns", Domain: "*." + puny, DNSProvider: "cloudflare"})
	if fpWildIDN != fpWildPuny {
		t.Fatalf("expected identical wildcard IDN fingerprints, got %q vs %q", fpWildIDN, fpWildPuny)
	}
	if fpWildPuny == fpPuny {
		t.Fatal("wildcard and non-wildcard fingerprints must differ")
	}

	acmeDir := t.TempDir()
	certDir := t.TempDir()
	seedACMEStorage(t, acmeDir, puny)

	mgr := NewManager(config.CertConfig{
		CertMode:       "http",
		Domain:         " " + idn + " ",
		ACMEStorageDir: acmeDir,
		CertDir:        certDir,
	})
	t.Cleanup(mgr.Stop)

	ctx := context.Background()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("Start with IDN domain: %v", err)
	}
	mgr.mu.Lock()
	gotDomain := mgr.acmeDomain
	gotGen := mgr.acmeGen
	mgr.mu.Unlock()
	if gotDomain != puny {
		t.Fatalf("mgr.acmeDomain = %q, want %q", gotDomain, puny)
	}

	// Reconfiguring with equivalent punycode domain must not tear down ACME.
	changed, err := mgr.Reconfigure(ctx, config.CertConfig{
		CertMode:       "http",
		Domain:         puny,
		ACMEStorageDir: acmeDir,
		CertDir:        certDir,
	})
	if err != nil {
		t.Fatalf("Reconfigure equivalent punycode: %v", err)
	}
	if changed {
		t.Fatal("expected changed=false for equivalent punycode domain")
	}
	mgr.mu.Lock()
	afterGen := mgr.acmeGen
	mgr.mu.Unlock()
	if afterGen != gotGen {
		t.Fatalf("expected acmeGen to remain %d across equivalent IDN/punycode Reconfigure, got %d", gotGen, afterGen)
	}
}

type blockingStorage struct {
	certmagic.Storage
	loadStarted chan struct{}
	releaseLoad chan struct{}
	once        sync.Once
}

func (b *blockingStorage) Load(ctx context.Context, key string) ([]byte, error) {
	b.once.Do(func() {
		close(b.loadStarted)
		<-b.releaseLoad
	})
	return b.Storage.Load(ctx, key)
}

// Regression test for Bug 4: stale generation loadPEMFromStorageWithDir and
// syncSharedACMEStorage must not overwrite newer material/disk PEM or set renewed.
func TestACMEStorageReload_StaleGenerationRace(t *testing.T) {
	ctx := context.Background()
	const domain = "race.example.com"
	const issuerKey = "test-issuer"

	t.Run("loadPEMFromStorageWithDir", func(t *testing.T) {
		acmeDir := t.TempDir()
		certDir := t.TempDir()
		baseStorage := &certmagic.FileStorage{Path: acmeDir}
		staleCert, staleKey := generateSelfSignedPair(t, domain)
		if err := baseStorage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), staleCert); err != nil {
			t.Fatalf("seed stale cert: %v", err)
		}
		if err := baseStorage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), staleKey); err != nil {
			t.Fatalf("seed stale key: %v", err)
		}

		newCert, newKey := generateSelfSignedPair(t, "new.example.com")
		m := NewManager(config.CertConfig{CertDir: certDir})
		m.mu.Lock()
		m.acmeGen = 1
		m.mu.Unlock()

		bs := &blockingStorage{
			Storage:     baseStorage,
			loadStarted: make(chan struct{}),
			releaseLoad: make(chan struct{}),
		}

		type res struct {
			applied bool
			err     error
		}
		done := make(chan res, 1)
		go func() {
			applied, err := m.loadPEMFromStorageWithDir(ctx, bs, issuerKey, domain, certDir, 1)
			done <- res{applied: applied, err: err}
		}()

		<-bs.loadStarted
		// Simulate Reconfigure tearing down gen 1 and switching to new material.
		m.tearDownACME()
		m.storePEMTo(certDir, newCert, newKey)
		close(bs.releaseLoad)

		r := <-done
		if r.err != nil {
			t.Fatalf("unexpected error: %v", r.err)
		}
		if r.applied {
			t.Fatal("expected applied=false for stale generation")
		}
		if m.renewed.Load() {
			t.Fatal("expected renewed=false after stale generation reload")
		}
		if !bytes.Equal(m.TLSCert().CertPEM, newCert) {
			t.Fatal("stale generation overwrote newer in-memory certificate")
		}
		diskCert, err := os.ReadFile(filepath.Join(certDir, "cert.pem"))
		if err != nil {
			t.Fatalf("read persisted cert: %v", err)
		}
		if !bytes.Equal(diskCert, newCert) {
			t.Fatal("stale generation overwrote newer persisted certificate on disk")
		}
	})

	t.Run("syncSharedACMEStorage", func(t *testing.T) {
		acmeDir := t.TempDir()
		certDir := t.TempDir()
		baseStorage := &certmagic.FileStorage{Path: acmeDir}
		initCert, initKey := generateSelfSignedPair(t, domain)
		stalePeerCert, stalePeerKey := generateSelfSignedPair(t, domain)
		if err := baseStorage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), stalePeerCert); err != nil {
			t.Fatalf("seed peer cert: %v", err)
		}
		if err := baseStorage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), stalePeerKey); err != nil {
			t.Fatalf("seed peer key: %v", err)
		}

		bs := &blockingStorage{
			Storage:     baseStorage,
			loadStarted: make(chan struct{}),
			releaseLoad: make(chan struct{}),
		}

		m := NewManager(config.CertConfig{CertDir: certDir, ACMEStorageDir: acmeDir, Domain: domain})
		m.storePEMTo(certDir, initCert, initKey)
		m.mu.Lock()
		m.acmeStarted = true
		m.acmeGen = 1
		m.acmeStorageRef = bs
		m.acmeIssuerKey = issuerKey
		m.acmeDomain = domain
		m.mu.Unlock()

		newCert, newKey := generateSelfSignedPair(t, "switched.example.com")

		done := make(chan bool, 1)
		go func() {
			done <- m.syncSharedACMEStorage(ctx, true)
		}()

		<-bs.loadStarted
		m.tearDownACME()
		m.storePEMTo(certDir, newCert, newKey)
		close(bs.releaseLoad)

		if <-done {
			t.Fatal("expected syncSharedACMEStorage to return false after generation teardown")
		}
		if !bytes.Equal(m.TLSCert().CertPEM, newCert) {
			t.Fatal("stale syncSharedACMEStorage overwrote newer in-memory certificate")
		}
		diskCert, err := os.ReadFile(filepath.Join(certDir, "cert.pem"))
		if err != nil {
			t.Fatalf("read persisted cert: %v", err)
		}
		if !bytes.Equal(diskCert, newCert) {
			t.Fatal("stale syncSharedACMEStorage overwrote newer persisted certificate on disk")
		}
	})

	t.Run("onEvent_stale_generation_does_not_signal_renewed", func(t *testing.T) {
		acmeDir := t.TempDir()
		certDir := t.TempDir()
		_, _, issuerKey := seedACMEStorage(t, acmeDir, domain)

		mgr := NewManager(config.CertConfig{
			CertMode:       "http",
			Domain:         domain,
			ACMEStorageDir: acmeDir,
			CertDir:        certDir,
		})
		t.Cleanup(mgr.Stop)

		if err := mgr.Start(ctx); err != nil {
			t.Fatalf("Start acme: %v", err)
		}
		mgr.mu.Lock()
		oldMagic := mgr.magic
		mgr.mu.Unlock()

		// Update storage with a renewed cert, tear down ACME, then invoke old OnEvent.
		renewedCert, renewedKey := generateSelfSignedPair(t, domain)
		storage := &certmagic.FileStorage{Path: acmeDir}
		if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), renewedCert); err != nil {
			t.Fatalf("store renewed cert: %v", err)
		}
		if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), renewedKey); err != nil {
			t.Fatalf("store renewed key: %v", err)
		}

		newCert, newKey := generateSelfSignedPair(t, "replaced.example.com")
		mgr.tearDownACME()
		mgr.storePEMTo(certDir, newCert, newKey)

		if err := oldMagic.OnEvent(ctx, "cert_obtained", map[string]any{
			"renewal": true,
			"issuer":  issuerKey,
		}); err != nil {
			t.Fatalf("oldMagic.OnEvent: %v", err)
		}
		if mgr.renewed.Load() {
			t.Fatal("stale OnEvent must not set renewed=true")
		}
		if !bytes.Equal(mgr.TLSCert().CertPEM, newCert) {
			t.Fatal("stale OnEvent overwrote newer in-memory certificate")
		}
	})
}

func TestManager_ReconfigureRollbackRestoresDiskPEM(t *testing.T) {
	ctx := context.Background()
	certDir := t.TempDir()
	acmeDir := t.TempDir()

	oldCert, oldKey := generateSelfSignedPair(t, "old.example.com")
	seedACMEStorage(t, acmeDir, "new.example.com")

	mgr := NewManager(config.CertConfig{
		CertMode:    "content",
		CertContent: string(oldCert),
		KeyContent:  string(oldKey),
		CertDir:     certDir,
	})
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("initial Start: %v", err)
	}
	t.Cleanup(mgr.Stop)

	mgr.acmeObtain = func(context.Context, *certmagic.Config, string) error { return nil }
	mgr.acmeManage = func(context.Context, *certmagic.Config, []string) error {
		return errors.New("manage failed")
	}

	_, err := mgr.Reconfigure(ctx, config.CertConfig{
		CertMode:       "http",
		Domain:         "new.example.com",
		CertDir:        certDir,
		ACMEStorageDir: acmeDir,
	})
	if err == nil {
		t.Fatal("expected Reconfigure error")
	}
	if !bytes.Equal(mgr.TLSCert().CertPEM, oldCert) || !bytes.Equal(mgr.TLSCert().KeyPEM, oldKey) {
		t.Fatal("expected rollback to restore old in-memory cert")
	}
	diskCert, err := os.ReadFile(filepath.Join(certDir, "cert.pem"))
	if err != nil {
		t.Fatalf("read disk cert.pem: %v", err)
	}
	diskKey, err := os.ReadFile(filepath.Join(certDir, "key.pem"))
	if err != nil {
		t.Fatalf("read disk key.pem: %v", err)
	}
	if !bytes.Equal(diskCert, oldCert) || !bytes.Equal(diskKey, oldKey) {
		t.Fatal("expected rollback to restore old cert/key on disk")
	}
}

func TestCloudflareOnlyDNSProvider(t *testing.T) {
	for _, name := range []string{"cloudflare", "cf", "Cloudflare", " CF "} {
		if !SupportsDNSProvider(name) {
			t.Errorf("SupportsDNSProvider(%q) = false, want true", name)
		}
		if _, err := newDNSProviderFor(config.CertConfig{
			DNSProvider: name,
			DNSEnv:      map[string]string{"CF_API_TOKEN": "tok"},
		}); err != nil {
			t.Errorf("newDNSProviderFor(%q): %v", name, err)
		}
	}
	for _, name := range []string{"", "alidns", "route53", "unknown"} {
		if SupportsDNSProvider(name) {
			t.Errorf("SupportsDNSProvider(%q) = true, want false", name)
		}
		if _, err := newDNSProviderFor(config.CertConfig{DNSProvider: name}); err == nil {
			t.Errorf("newDNSProviderFor(%q) succeeded, want error", name)
		}
	}
	if _, err := newDNSProviderFor(config.CertConfig{DNSProvider: "cloudflare"}); err == nil {
		t.Fatal("expected missing token error for cloudflare")
	}
}

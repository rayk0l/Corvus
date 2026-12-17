package certstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var auditNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// makeSelfSigned generates one CA certificate and returns its DER bytes.
func makeSelfSigned(t *testing.T, cn string, notBefore, notAfter time.Time,
	algo x509.SignatureAlgorithm, key crypto.Signer) []byte {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    algo,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create %s: %v", cn, err)
	}
	return der
}

func writePEM(t *testing.T, dir, name string, der []byte) {
	t.Helper()
	block := &pem.Block{Type: "CERTIFICATE", Bytes: der}
	if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o644); err != nil {
		t.Fatal(err)
	}
}

// auditFixture builds a temp bundle dir with a valid CA (.pem), an
// expired CA (.pem) and a SHA-1-signed CA (.crt), plus one garbage file.
func auditFixture(t *testing.T) []*x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writePEM(t, dir, "valid.pem", makeSelfSigned(t,
		"Corvus Test Valid CA",
		auditNow.Add(-24*time.Hour), auditNow.Add(365*24*time.Hour),
		x509.SHA256WithRSA, key))
	writePEM(t, dir, "expired.pem", makeSelfSigned(t,
		"Corvus Test Expired CA",
		auditNow.Add(-720*time.Hour), auditNow.Add(-24*time.Hour),
		x509.SHA256WithRSA, key))
	writePEM(t, dir, "weak.crt", makeSelfSigned(t,
		"Corvus Test Weak CA",
		auditNow.Add(-24*time.Hour), auditNow.Add(365*24*time.Hour),
		x509.SHA1WithRSA, key))
	if err := os.WriteFile(filepath.Join(dir, "garbage.pem"), []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	certs := loadPEMCerts([]string{dir})
	if len(certs) != 3 {
		t.Fatalf("loadPEMCerts got %d certs, want 3 (garbage skipped)", len(certs))
	}
	return certs
}

// fpOfDER returns the lowercase SHA-256 fingerprint the rogue-CA
// check compares against the trusted baseline.
func fpOfDER(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func TestLoadPEMCertsSubjects(t *testing.T) {
	certs := auditFixture(t)
	got := map[string]bool{}
	for _, c := range certs {
		got[c.Subject.CommonName] = true
	}
	for _, want := range []string{"Corvus Test Valid CA", "Corvus Test Expired CA", "Corvus Test Weak CA"} {
		if !got[want] {
			t.Errorf("missing subject %q; got %v", want, got)
		}
	}
}

func TestAuditCertsAggregates(t *testing.T) {
	certs := auditFixture(t)
	// nil trusted set disables the rogue-CA check; expired/weak only.
	findings := auditCerts(certs, auditNow, nil)
	if len(findings) != 2 {
		t.Fatalf("got %d findings (%+v), want 2 aggregate findings", len(findings), findings)
	}
	exp, weakF := findings[0], findings[1]

	if exp.Risk.String() != "INFO" ||
		exp.Title != "Certificate store: 1 expired/not-yet-valid certificate(s)" {
		t.Errorf("expired finding = %s / %q", exp.Risk, exp.Title)
	}
	if exp.Confidence != 70 || exp.MitreID != "" {
		t.Errorf("expired conf/mitre = %d/%q, want 70/empty", exp.Confidence, exp.MitreID)
	}
	if n, _ := exp.Details["count"].(int); n != 1 {
		t.Errorf("expired count = %v, want 1", exp.Details["count"])
	}
	sample, _ := exp.Details["sample"].([]string)
	if len(sample) != 1 || sample[0] != "CN=Corvus Test Expired CA" {
		t.Errorf("expired sample = %v, want the expired subject", sample)
	}

	if weakF.Risk.String() != "MEDIUM" ||
		weakF.Title != "Weak-algorithm certificates in store: 1" {
		t.Errorf("weak finding = %s / %q", weakF.Risk, weakF.Title)
	}
	if weakF.Confidence != 70 || weakF.MitreID != "" {
		t.Errorf("weak conf/mitre = %d/%q, want 70/empty", weakF.Confidence, weakF.MitreID)
	}
	sample, _ = weakF.Details["sample"].([]string)
	if len(sample) != 1 || sample[0] != "CN=Corvus Test Weak CA" {
		t.Errorf("weak sample = %v, want the weak subject", sample)
	}
}

func TestAuditCertsNothingFoundNil(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := makeSelfSigned(t, "Only Valid CA",
		auditNow.Add(-time.Hour), auditNow.Add(time.Hour), x509.ECDSAWithSHA256, key)
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if got := auditCerts([]*x509.Certificate{parsed}, auditNow, nil); got != nil {
		t.Errorf("clean store should produce nil findings, got %+v", got)
	}
}

func TestAuditCertsSampleCappedAtEight(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for i := 0; i < 10; i++ {
		der := makeSelfSigned(t, fmt.Sprintf("Expired Bulk CA %d", i),
			auditNow.Add(-2*720*time.Hour), auditNow.Add(-time.Duration(i+1)*time.Hour),
			x509.ECDSAWithSHA256, key)
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, parsed)
	}
	findings := auditCerts(certs, auditNow, nil)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1 (all expired, none weak)", len(findings))
	}
	if n, _ := findings[0].Details["count"].(int); n != 10 {
		t.Errorf("count = %v, want 10", findings[0].Details["count"])
	}
	sample, _ := findings[0].Details["sample"].([]string)
	if len(sample) != 8 {
		t.Errorf("sample capped at 8, got %d", len(sample))
	}
}

// TestLoadPEMCertsMultiBlockFile writes two certificates into a single
// concatenated .pem file; loadPEMCerts must return both and auditCerts
// must aggregate across them.
func TestLoadPEMCertsMultiBlockFile(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	blocks := []struct {
		cn       string
		notAfter time.Time
	}{
		{"Corvus Multi Valid CA", auditNow.Add(365 * 24 * time.Hour)},
		{"Corvus Multi Expired CA", auditNow.Add(-24 * time.Hour)},
	}
	var buf bytes.Buffer
	for _, b := range blocks {
		block := &pem.Block{Type: "CERTIFICATE", Bytes: makeSelfSigned(t,
			b.cn, auditNow.Add(-24*time.Hour), b.notAfter, x509.SHA256WithRSA, key)}
		buf.Write(pem.EncodeToMemory(block))
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.pem"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	certs := loadPEMCerts([]string{dir})
	if len(certs) != 2 {
		t.Fatalf("loadPEMCerts got %d certs, want 2 from one multi-block .pem", len(certs))
	}
	findings := auditCerts(certs, auditNow, nil)
	if len(findings) != 1 {
		t.Fatalf("got %d findings (%+v), want 1 expired aggregate", len(findings), findings)
	}
	if n, _ := findings[0].Details["count"].(int); n != 1 {
		t.Errorf("expired count = %v, want 1", findings[0].Details["count"])
	}
	sample, _ := findings[0].Details["sample"].([]string)
	if len(sample) != 1 || sample[0] != "CN=Corvus Multi Expired CA" {
		t.Errorf("expired sample = %v, want CN=Corvus Multi Expired CA", sample)
	}
}

func TestLoadPEMCertsEmptyAndMissing(t *testing.T) {
	empty := t.TempDir()
	if got := loadPEMCerts([]string{empty}); len(got) != 0 {
		t.Errorf("empty dir should yield 0 certs, got %d", len(got))
	}
	if got := loadPEMCerts([]string{filepath.Join(empty, "nope")}); len(got) != 0 {
		t.Errorf("missing dir should yield 0 certs, got %d", len(got))
	}
	if got := auditCerts(nil, auditNow, nil); got != nil {
		t.Errorf("no certs -> nil findings, got %+v", got)
	}
}

// validCA mints one currently-valid self-signed CA and returns its
// parsed certificate plus DER.
func validCA(t *testing.T, cn string) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := makeSelfSigned(t, cn,
		auditNow.Add(-24*time.Hour), auditNow.Add(365*24*time.Hour),
		x509.ECDSAWithSHA256, key)
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return parsed, der
}

func TestAuditCertsUnknownRootFinding(t *testing.T) {
	known, knownDER := validCA(t, "Corvus Known Root CA")
	rogue, rogueDER := validCA(t, "Corvus Rogue Root CA")
	trusted := map[string]bool{fpOfDER(knownDER): true}

	findings := auditCerts([]*x509.Certificate{known, rogue}, auditNow, trusted)
	if len(findings) != 1 {
		t.Fatalf("got %d findings (%+v), want exactly 1 unknown-root finding", len(findings), findings)
	}
	f := findings[0]
	if f.Risk.String() != "MEDIUM" ||
		f.Title != "Unknown root certificates in store: 1" {
		t.Errorf("finding = %s / %q", f.Risk, f.Title)
	}
	if f.Confidence != 60 || f.MitreID != "T1553.004" {
		t.Errorf("conf/mitre = %d/%q, want 60/T1553.004", f.Confidence, f.MitreID)
	}
	if n, _ := f.Details["count"].(int); n != 1 {
		t.Errorf("count = %v, want 1", f.Details["count"])
	}
	sample, _ := f.Details["sample"].([]string)
	if len(sample) != 1 || sample[0] != "CN=Corvus Rogue Root CA" {
		t.Errorf("sample = %v, want the rogue subject only", sample)
	}
	fingerprints, _ := f.Details["sample_sha256"].([]string)
	if len(fingerprints) != 1 || fingerprints[0] != fpOfDER(rogueDER) {
		t.Errorf("sample_sha256 = %v, want the rogue fingerprint aligned with the subject", fingerprints)
	}
}

func TestThumbprintMatchesWindowsSHA1Format(t *testing.T) {
	// SHA-1("abc"), uppercase as certmgr and the Cert: drive display it.
	if got := thumbprintOf([]byte("abc")); got != "A9993E364706816ABA3E25717850C26C9CD0D89D" {
		t.Fatalf("thumbprint = %s", got)
	}
}

func TestAuditCertsUnknownRootDisabledOnEmptyTrustedSet(t *testing.T) {
	rogue, _ := validCA(t, "Corvus Rogue Root CA")
	for name, trusted := range map[string]map[string]bool{
		"nil":   nil,
		"empty": {},
	} {
		if got := auditCerts([]*x509.Certificate{rogue}, auditNow, trusted); got != nil {
			t.Errorf("%s trusted set must disable the check (no flag-everything), got %+v",
				name, got)
		}
	}
}

func TestAuditCertsUnknownRootAllKnownNil(t *testing.T) {
	a, aDER := validCA(t, "Corvus Baseline CA A")
	b, bDER := validCA(t, "Corvus Baseline CA B")
	trusted := map[string]bool{fpOfDER(aDER): true, fpOfDER(bDER): true}
	if got := auditCerts([]*x509.Certificate{a, b}, auditNow, trusted); got != nil {
		t.Errorf("all-known store should be nil, got %+v", got)
	}
}

func TestAuditCertsUnknownRootIgnoresNonCALeavesAndCapsSample(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// non-CA leaf, unknown fingerprint: must never enter the aggregate
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "Corvus Unknown Leaf"},
		NotBefore:    auditNow.Add(-24 * time.Hour),
		NotAfter:     auditNow.Add(365 * 24 * time.Hour),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, leafTpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	var certs []*x509.Certificate
	for i := 0; i < 10; i++ {
		c, _ := validCA(t, fmt.Sprintf("Corvus Rogue Bulk CA %d", i))
		certs = append(certs, c)
	}
	findings := auditCerts(append(certs, leaf), auditNow, map[string]bool{"deadbeef": true})
	if len(findings) != 1 {
		t.Fatalf("got %d findings (%+v), want 1 unknown-root finding", len(findings), findings)
	}
	if n, _ := findings[0].Details["count"].(int); n != 10 {
		t.Errorf("count = %v, want 10 (non-CA leaf excluded)", findings[0].Details["count"])
	}
	sample, _ := findings[0].Details["sample"].([]string)
	if len(sample) != 8 {
		t.Errorf("sample capped at 8, got %d", len(sample))
	}
}

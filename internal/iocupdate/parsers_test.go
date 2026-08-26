package iocupdate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParsePlainLines(t *testing.T) {
	raw := "# comment line\n1.2.3.4\n\n  5.6.7.8  \n# another\n9.9.9.9\n"
	got := parsePlainLines(raw)
	want := map[string]bool{"1.2.3.4": true, "5.6.7.8": true, "9.9.9.9": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParsePlainLinesLowercases(t *testing.T) {
	got := parsePlainLines("ABC.COM\n")
	if !got["abc.com"] {
		t.Errorf("expected lowercase entry, got %v", got)
	}
}

func TestParseURLhausDomains(t *testing.T) {
	raw := "# h\nhttp://evil.com:8080/path?a=1\nhttps://192.168.1.1/x\n" +
		"http://shop.evil.com.\nnot a url\n"
	got := parseURLhausDomains(raw)
	want := map[string]bool{"evil.com": true, "shop.evil.com": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v (raw IP and garbage must be skipped)", got, want)
	}
}

func TestParseHostfile(t *testing.T) {
	raw := "# commented\n127.0.0.1 malware.example\n0.0.0.0 localhost\n" +
		"127.0.0.1 bad.phish.\nsingleword\n"
	got := parseHostfile(raw)
	want := map[string]bool{"malware.example": true, "bad.phish": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v (localhost + dotless skipped)", got, want)
	}
}

func TestParseC2IntelCSV(t *testing.T) {
	raw := "ip,port,framework,first_seen,last_seen\n1.1.1.1,443,cobaltstrike,2024-01-01,2024-01-02\n" +
		"notanip,80,x,y,z\n# comment\n2.2.2.2,8443,sliver,a,b\n"
	got := parseC2IntelCSV(raw)
	want := map[string]bool{"1.1.1.1": true, "2.2.2.2": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// makeTestRootCert mints one self-signed CA cert and returns its
// PEM block text plus the expected lowercase SHA-256 fingerprint of
// the DER body — the same fixture pattern pemaudit_test uses.
func makeTestRootCert(t *testing.T, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create %s: %v", cn, err)
	}
	fp := sha256.Sum256(der)
	block := &pem.Block{Type: "CERTIFICATE", Bytes: der}
	return string(pem.EncodeToMemory(block)), hex.EncodeToString(fp[:])
}

func TestParseTrustedRootsExtractsFingerprints(t *testing.T) {
	pem1, fp1 := makeTestRootCert(t, "Test Root CA One")
	pem2, fp2 := makeTestRootCert(t, "Test Root CA Two")
	raw := "# Mozilla bundle style input\n" + pem1 +
		"\nrandom prose between blocks is ignored\n" + pem2
	got := parseTrustedRoots(raw)
	want := map[string]bool{fp1: true, fp2: true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, fp := range []string{fp1, fp2} {
		if len(fp) != 64 || strings.ToLower(fp) != fp {
			t.Errorf("fingerprint %q not 64 lowercase hex chars", fp)
		}
	}
}

func TestParseTrustedRootsSkipsGarbageAndNonCertBlocks(t *testing.T) {
	_, fp := makeTestRootCert(t, "Test Root CA Keep")
	raw := "plain garbage, no pem at all\n" +
		"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" +
		"more noise\n" +
		// invalid base64 body -> pem.Decode drops the whole block
		"-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n" +
		// unterminated block -> never decoded
		"-----BEGIN CERTIFICATE-----\nAAAA\n"
	got := parseTrustedRoots(raw)
	if len(got) != 0 {
		t.Errorf("garbage must yield no entries, got %v", got)
	}
	if got[fp] {
		t.Error("unrelated fingerprint leaked into result")
	}
}

func TestParseTrustedRootsSkipsValidPEMInvalidDER(t *testing.T) {
	raw := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	if got := parseTrustedRoots(raw); len(got) != 0 {
		t.Errorf("well-formed PEM with junk DER must yield no entries, got %v", got)
	}
}

func TestParseTrustedRootsRecoversAfterCorruptBlock(t *testing.T) {
	pemPre, fpPre := makeTestRootCert(t, "Test Root CA Pre")
	pemPost, fpPost := makeTestRootCert(t, "Test Root CA Post")
	raw := "# bundle start\n" + pemPre +
		// END-less truncated block: pem.Decode gives up on the whole rest
		"\ntruncated block follows\n-----BEGIN CERTIFICATE-----\nZm9vYmFy\n" +
		pemPost
	got := parseTrustedRoots(raw)
	want := map[string]bool{fpPre: true, fpPost: true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v (valid certs around a corrupt block must both parse)", got, want)
	}
}

func TestParseTrustedRootsEmptyInput(t *testing.T) {
	for _, raw := range []string{"", "\n\n", "# only comments\n"} {
		if got := parseTrustedRoots(raw); len(got) != 0 {
			t.Errorf("parseTrustedRoots(%q) = %v, want empty", raw, got)
		}
	}
}

// trustedRootsFixturePEM builds a small multi-cert bundle for updater
// tests along with its expected entry count.
func trustedRootsFixturePEM(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, cn := range []string{"Fixture Root A", "Fixture Root B"} {
		p, _ := makeTestRootCert(t, cn)
		b.WriteString(p)
	}
	return b.String()
}

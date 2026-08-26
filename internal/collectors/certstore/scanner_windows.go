//go:build windows

// Windows certificate store scanning: crypt32 enumeration of the Root
// and AuthRoot stores including Sprint-7 aggregation and appliance-CA
// downgrades.
package certstore

import (
	"context"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/rayk0l/corvus/internal/core"
)

var (
	dllCrypt32 = windows.NewLazySystemDLL("crypt32.dll")
	procOpenStore   = dllCrypt32.NewProc("CertOpenSystemStoreW")
	procEnumCerts   = dllCrypt32.NewProc("CertEnumCertificatesInStore")
	procGetName     = dllCrypt32.NewProc("CertGetNameStringW")
	procCloseStore  = dllCrypt32.NewProc("CertCloseStore")
)

const (
	encodingPKCS7ASN = 0x00010001
	nameSimpleDisplay = 4
	nameIssuerFlag    = 0x1
)

type filetime struct{ Lo, Hi uint32 }

func (f filetime) time() time.Time {
	n := int64(uint64(f.Hi)<<32 | uint64(f.Lo))
	return time.Unix((n/10_000_000)-11644473600, 0).UTC()
}

type blob struct {
	Cb uint32
	Pb *byte
}

type algID struct {
	ObjID      *byte
	Parameters blob
}

type certInfo struct {
	Version   uint32
	Serial    blob
	SigAlg    algID
	Issuer    blob
	NotBefore filetime
	NotAfter  filetime
	Subject   blob
}

type certContext struct {
	EncodingType uint32
	Encoded      uintptr
	EncodedLen   uint32
	Info         *certInfo
	Store        uintptr
}

func oidFrom(p *byte) string {
	if p == nil {
		return ""
	}
	raw := unsafe.Slice(p, 32)
	for i, c := range raw {
		if c == 0 {
			return string(raw[:i])
		}
	}
	return string(raw)
}

func nameFromBlob(b blob) string {
	if b.Pb == nil || b.Cb == 0 {
		return ""
	}
	data := unsafe.Slice((*uint16)(unsafe.Pointer(b.Pb)), b.Cb/2)
	return strings.TrimSpace(windows.UTF16ToString(data))
}

func certName(ctx *certContext, flags uint32) string {
	const max = 512
	buf := make([]uint16, max)
	n, _, _ := procGetName.Call(
		uintptr(unsafe.Pointer(ctx)),
		nameSimpleDisplay, uintptr(flags), 0,
		uintptr(unsafe.Pointer(&buf[0])), max,
	)
	if n <= 1 {
		return ""
	}
	return windows.UTF16ToString(buf[:n-1])
}

func utf16Ptr(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

type storeCert struct {
	subject, issuer string
	notAfter        time.Time
	sigOID          string
	selfSigned      bool
}

func enumStore(store string) []storeCert {
	h, _, _ := procOpenStore.Call(0, uintptr(unsafe.Pointer(utf16Ptr(store))))
	if h == 0 {
		return nil
	}
	defer procCloseStore.Call(h, 0)

	var out []storeCert
	var prev uintptr
	for {
		p, _, _ := procEnumCerts.Call(h, prev)
		if p == 0 {
			break
		}
		prev = p
		ctx := (*certContext)(unsafe.Pointer(p))
		if ctx.Info == nil {
			continue
		}
		sc := storeCert{
			subject:    certName(ctx, 0),
			issuer:     certName(ctx, nameIssuerFlag),
			notAfter:   ctx.Info.NotAfter.time(),
			sigOID:     oidFrom(ctx.Info.SigAlg.ObjID),
			selfSigned: equalBlob(ctx.Info.Subject, ctx.Info.Issuer),
		}
		out = append(out, sc)
	}
	return out
}

func equalBlob(a, b blob) bool {
	if a.Cb != b.Cb || a.Pb == nil || b.Pb == nil {
		return false
	}
	as := unsafe.Slice(a.Pb, a.Cb)
	bs := unsafe.Slice(b.Pb, b.Cb)
	return string(as) == string(bs)
}

var enterpriseCAPattern = regexp.MustCompile(`^fgt[a-z0-9]{6,}$`)

func enterpriseCALabel(subject string) string {
	if enterpriseCAPattern.MatchString(normalize(subject)) {
		return "FortiGate appliance default certificate"
	}
	return ""
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	seen := map[string]bool{}
	total := 0
	now := time.Now()

	var expired []aggEntry
	var weakTrusted []aggEntry

	emit := func(f core.Finding) { findings = append(findings, f) }

	for _, storeName := range []string{"Root", "AuthRoot"} {
		certs := enumStore(storeName)
		total += len(certs)

		for _, c := range certs {
			select {
			case <-ctx.Done():
				return findings, ctx.Err()
			default:
			}
			key := strings.ToLower(c.subject) + "|" + strings.ToLower(c.issuer) + "|" + c.sigOID
			if seen[key] {
				continue
			}
			seen[key] = true

			trusted := IsTrustedIssuer(c.issuer) || IsTrustedIssuer(c.subject)
			if trusted {
				continue // known-good root — only aggregated checks below
			}

			appliance := enterpriseCALabel(c.subject)
			switch {
			case c.selfSigned && appliance != "":
				f := core.NewFinding(moduleName, core.RiskMedium,
					fmt.Sprintf("Appliance root CA: %s", c.subject),
					fmt.Sprintf("Self-signed certificate appears to be a %s — "+
						"common for corporate SSL/TLS inspection. Verify ownership.", appliance))
				f.Confidence = 55
				f.Details = map[string]any{"subject": c.subject, "store": storeName}
				f.MitreID = "T1553.004"
				f.Remediation = "Confirm it was installed by your IT department."
				emit(f)
			case c.selfSigned:
				f := core.NewFinding(moduleName, core.RiskHigh,
					fmt.Sprintf("Unknown self-signed root CA: %s", c.subject),
					fmt.Sprintf("Self-signed certificate from untrusted issuer '%s' in %s store.",
						c.issuer, storeName))
				f.Confidence = 85
				f.Details = map[string]any{"subject": c.subject, "store": storeName}
				f.MitreID = "T1553.004"
				f.Remediation = "Investigate; remove via certmgr.msc if not intentional."
				emit(f)
			default:
				f := core.NewFinding(moduleName, core.RiskMedium,
					fmt.Sprintf("Untrusted root CA issuer: %s", c.subject),
					fmt.Sprintf("Certificate issued by '%s' is not in the known trusted list.", c.issuer))
				f.Confidence = 60
				f.Details = map[string]any{"subject": c.subject, "store": storeName}
				f.MitreID = "T1553.004"
				f.Remediation = "Verify this certificate is legitimate."
				emit(f)
			}
		}

		// Aggregated legacy checks per cert (trusted-only summaries).
		for _, c := range certs {
			if !IsTrustedIssuer(c.issuer) && !IsTrustedIssuer(c.subject) {
				continue
			}
			if !c.notAfter.IsZero() && c.notAfter.Before(now) {
				expired = append(expired, aggEntry{
					subject: c.subject, store: storeName,
					extra: c.notAfter.Format("2006-01-02")})
			}
			if algo, ok := weakAlgorithms[c.sigOID]; ok {
				weakTrusted = append(weakTrusted, aggEntry{
					subject: c.subject, store: storeName, extra: algo})
			}
		}
	}

	if len(expired) > 0 {
		f := core.NewFinding(moduleName, core.RiskInfo,
			fmt.Sprintf("Expired root certificates present (%d)", len(expired)),
			"Legacy Windows-shipped roots expire naturally; Windows Update manages replacements.")
		f.Confidence = 30
		f.Details = map[string]any{"count": len(expired), "sample": sampleSubjects(expired)}
		f.MitreID = "T1553.004"
		findings = append(findings, f)
	}
	if len(weakTrusted) > 0 {
		f := core.NewFinding(moduleName, core.RiskInfo,
			fmt.Sprintf("Trusted roots with legacy signature algorithms (%d)", len(weakTrusted)),
			"Known-trusted roots using MD5/SHA1 signatures — informational.")
		f.Confidence = 25
		f.Details = map[string]any{"count": len(weakTrusted), "sample": sampleWeak(weakTrusted)}
		f.MitreID = "T1553.004"
		findings = append(findings, f)
	}

	fmt.Printf("  [i] %d certificates checked\n", total)
	return findings, nil
}

// aggEntry is one aggregated summary row (expired / weak-algo roots).
type aggEntry struct{ subject, store, extra string }

func sampleSubjects(entries []aggEntry) string {
	var parts []string
	for i, e := range entries {
		if i == 5 {
			break
		}
		parts = append(parts, e.subject)
	}
	return strings.Join(parts, ", ")
}

func sampleWeak(entries []aggEntry) string {
	var parts []string
	for i, e := range entries {
		if i == 5 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s [%s]", e.subject, e.extra))
	}
	return strings.Join(parts, ", ")
}

// keep binary import meaningful for struct packing on some toolchains
var _ = binary.LittleEndian

//go:build windows

package wintrust

// Signer certificate extraction for embedded Authenticode signatures.
//
// WinVerifyTrust only returns a verdict, so the signer identity is read
// separately: CryptQueryObject opens the file's embedded PKCS#7
// SignedData message, CryptMsgGetParam(CMSG_SIGNER_CERT_INFO_PARAM)
// yields the signer's Issuer+SerialNumber, CertFindCertificateInStore
// resolves the actual certificate and CertGetNameStringW renders its
// simple display name (CN).
//
// Catalog-signed files have no embedded message and legitimately return
// "" — callers must treat empty CN as "unknown", never as a negative.

import (
	"runtime"
	"syscall"
	"unsafe"

	"github.com/rayk0l/corvus/internal/pathguard"
)

const (
	certQueryObjectFile                  = 0x1      // CERT_QUERY_OBJECT_FILE
	certQueryContentFlagPKCS7SignedEmbed = 1 << 10  // CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED
	certQueryFormatFlagBinary            = 1 << 1   // CERT_QUERY_FORMAT_BINARY
	cmsgSignerCertInfoParam              = 7        // CMSG_SIGNER_CERT_INFO_PARAM
	certFindSubjectCert                  = 11 << 16 // CERT_FIND_SUBJECT_CERT
	certNameSimpleDisplayType            = 4        // CERT_NAME_SIMPLE_DISPLAY_TYPE
	maxSignerInfoBlob                    = 1 << 20  // sanity cap: 1 MiB
)

var (
	procCryptQueryObject           = dllCrypt32.NewProc("CryptQueryObject")
	procCryptMsgGetParam           = dllCrypt32.NewProc("CryptMsgGetParam")
	procCryptMsgClose              = dllCrypt32.NewProc("CryptMsgClose")
	procCertFindCertificateInStore = dllCrypt32.NewProc("CertFindCertificateInStore")
	procCertGetNameStringW         = dllCrypt32.NewProc("CertGetNameStringW")
	procCertFreeCertificateContext = dllCrypt32.NewProc("CertFreeCertificateContext")
	procCertCloseStore             = dllCrypt32.NewProc("CertCloseStore")
	procCertGetCtxProperty         = dllCrypt32.NewProc("CertGetCertificateContextProperty")
)

// cryptBlob mirrors CRYPT_INTEGER_BLOB / CRYPT_OBJID_BLOB.
type cryptBlob struct {
	CB uint32
	PB uintptr
}

// certAlgID mirrors CRYPT_ALGORITHM_IDENTIFIER.
type certAlgID struct {
	ObjID  uintptr
	Params cryptBlob
}

// certInfoFind mirrors the CERT_INFO prefix as defined in wincrypt.h:
// dwVersion, SerialNumber, SignatureAlgorithm, Issuer — the members
// CERT_FIND_SUBJECT_CERT reads (per MSDN: Issuer + SerialNumber).
// Field offsets must match the C layout on x64 exactly.
type certInfoFind struct {
	Version uint32
	_       uint32 // natural alignment pad
	Serial  cryptBlob
	SigAlg  certAlgID
	Issuer  cryptBlob
}

// signerContext bundles the handles owned after a successful
// openEmbeddedSigner: the resolved CERT_CONTEXT plus its message and
// store. Call release exactly once.
type signerContext struct {
	pcc   uintptr // CERT_CONTEXT*
	store uintptr // HCERTSTORE
	msg   uintptr // HCRYPTMSG
}

func (sc signerContext) release() {
	if sc.pcc != 0 {
		procCertFreeCertificateContext.Call(sc.pcc)
	}
	if sc.msg != 0 {
		procCryptMsgClose.Call(sc.msg)
	}
	if sc.store != 0 {
		procCertCloseStore.Call(sc.store, 0)
	}
}

// openEmbeddedSigner resolves the signer certificate context of the
// file's EMBEDDED Authenticode signature through the CryptQueryObject →
// CMSG_SIGNER_CERT_INFO_PARAM → CertFindCertificateInStore flow shared
// by SignerCommonName and SignerThumbprint.
func openEmbeddedSigner(path string) (signerContext, bool) {
	var sc signerContext
	var encType, contentType, formatType uint32
	if pathguard.Check(path) != nil {
		return sc, false
	}

	pw := utf16Ptr(path)
	r, _, _ := procCryptQueryObject.Call(
		uintptr(certQueryObjectFile),
		uintptr(unsafe.Pointer(pw)),
		uintptr(certQueryContentFlagPKCS7SignedEmbed),
		uintptr(certQueryFormatFlagBinary),
		0,
		uintptr(unsafe.Pointer(&encType)),
		uintptr(unsafe.Pointer(&contentType)),
		uintptr(unsafe.Pointer(&formatType)),
		uintptr(unsafe.Pointer(&sc.store)),
		uintptr(unsafe.Pointer(&sc.msg)),
	)
	if r == 0 || sc.store == 0 || sc.msg == 0 {
		return sc, false
	}

	var cb uint32
	r, _, _ = procCryptMsgGetParam.Call(
		sc.msg,
		uintptr(cmsgSignerCertInfoParam),
		0,
		0,
		uintptr(unsafe.Pointer(&cb)),
	)
	if r == 0 || cb == 0 || cb > maxSignerInfoBlob {
		sc.release() // store+msg acquired above; pcc still unset
		return signerContext{}, false
	}
	buf := make([]byte, cb+8) // +8 slack keeps the struct cast aligned
	if r, _, _ = procCryptMsgGetParam.Call(
		sc.msg,
		uintptr(cmsgSignerCertInfoParam),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&cb)),
	); r == 0 {
		sc.release() // store+msg acquired above; pcc still unset
		return signerContext{}, false
	}
	si := (*certInfoFind)(unsafe.Pointer(&buf[0]))

	var ci certInfoFind
	ci.Serial = si.Serial
	ci.Issuer = si.Issuer

	pcc, _, _ := procCertFindCertificateInStore.Call(
		sc.store,
		uintptr(encType),
		0,
		uintptr(certFindSubjectCert),
		uintptr(unsafe.Pointer(&ci)),
		0,
	)
	// Serial.PB and Issuer.PB are uintptrs into buf; keep their backing
	// storage alive until the native lookup has returned.
	runtime.KeepAlive(buf)
	if pcc == 0 {
		sc.release() // store+msg acquired above; pcc still unset
		return signerContext{}, false
	}
	sc.pcc = pcc
	return sc, true
}

// SignerCommonName returns the simple display name of the signer
// certificate of the file's EMBEDDED Authenticode signature. Returns ""
// for unsigned files, catalog-only signatures and any extraction
// failure — best-effort by design; never blocks scanning.
func SignerCommonName(path string) string {
	sc, ok := openEmbeddedSigner(path)
	if !ok {
		return ""
	}
	defer sc.release()

	var name [512]uint16
	n, _, _ := procCertGetNameStringW.Call(
		sc.pcc,
		uintptr(certNameSimpleDisplayType),
		0,
		0,
		uintptr(unsafe.Pointer(&name[0])),
		uintptr(len(name)),
	)
	if n < 2 || n > uintptr(len(name)) {
		return ""
	}
	return syscall.UTF16ToString(name[:n-1]) // n includes the terminator
}

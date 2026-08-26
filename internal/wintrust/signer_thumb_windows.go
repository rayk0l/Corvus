//go:build windows

package wintrust

// SHA-1 thumbprint of the signer certificate of the file's EMBEDDED
// Authenticode signature, read via CertGetCertificateContextProperty
// (CERT_SHA1_HASH_PROP_ID) on the context resolved by the shared
// openEmbeddedSigner flow.
//
// Embedded-only by design: catalog-signed files have no embedded
// message and return "" — stolen-cert abuse targets embedded
// signatures, so catalog files are out of revocation scope v1.
// Callers treat "" as "no local revocation verdict", never a positive.

import (
	"encoding/hex"
	"unsafe"
)

const (
	certSha1HashPropId = 3  // CERT_SHA1_HASH_PROP_ID
	maxHashPropBlob    = 64 // sanity cap: SHA-1 is 20 bytes; anything bigger is bogus
)

// SignerThumbprint returns the lowercase-hex SHA-1 thumbprint of the
// embedded signer certificate, or "" for unsigned files, catalog-only
// signatures and any extraction failure. Best-effort; never blocks
// scanning.
func SignerThumbprint(path string) string {
	sc, ok := openEmbeddedSigner(path)
	if !ok {
		return ""
	}
	defer sc.release()

	var cb uint32
	if r, _, _ := procCertGetCtxProperty.Call(
		sc.pcc,
		uintptr(certSha1HashPropId),
		0,
		uintptr(unsafe.Pointer(&cb)),
	); r == 0 || cb == 0 || cb > maxHashPropBlob {
		return ""
	}
	buf := make([]byte, cb)
	if r, _, _ := procCertGetCtxProperty.Call(
		sc.pcc,
		uintptr(certSha1HashPropId),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&cb)),
	); r == 0 {
		return ""
	}
	return hex.EncodeToString(buf)
}

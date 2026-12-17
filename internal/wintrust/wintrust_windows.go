//go:build windows

// Package wintrust wraps WinVerifyTrust (embedded Authenticode +
// catalog signing) behind a tiny cached API.
//
// Port of legacy-python scanner_core/utils.py Sprint 1.1 work:
// ctypes WinVerifyTrust ~11ms -> here native syscalls, sub-ms per file,
// with an in-process result cache shared across collectors.
package wintrust

import (
	"encoding/hex"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/rayk0l/corvus/internal/pathguard"
)

var (
	dllWintrust = syscall.NewLazyDLL("wintrust.dll")
	dllCrypt32  = syscall.NewLazyDLL("crypt32.dll")

	procWinVerifyTrust        = dllWintrust.NewProc("WinVerifyTrust")
	procAcquireContext2       = dllWintrust.NewProc("CryptCATAdminAcquireContext2")
	procCalcHashFromFileHnd2  = dllWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procEnumCatalogFromHash   = dllWintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCatalogInfoFromCtx    = dllWintrust.NewProc("CryptCATCatalogInfoFromContext")
	procReleaseCatalogContext = dllWintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procReleaseContext        = dllWintrust.NewProc("CryptCATAdminReleaseContext")
)

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
var actionGenericVerifyV2 = guid{
	0x00AAC56B, 0xCD44, 0x11D0,
	[8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

// DRIVER_ACTION_VERIFY identifies the system and driver catalog database.
var driverActionVerify = guid{
	0xF750E6C3, 0x38EE, 0x11D1,
	[8]byte{0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

const (
	wtdUINone                = 2
	wtdChoiceFile            = 1
	wtdChoiceCatalog         = 2
	wtdRevokeNone            = 0
	wtdStateActionVerify     = 1
	wtdCacheOnlyURLRetrieval = 0x1000 // fully offline — no CRL/OCSP fetch
	wtdSaferFlag             = 0x100
)

type wintrustFileInfo struct {
	CbStruct       uint32
	PCwszFilePath  *uint16
	HFile          syscall.Handle
	PgKnownSubject uintptr // *guid
}

type wintrustCatalogInfo struct {
	CbStruct             uint32
	DwCatalogVersion     uint32
	PCwszCatalogFilePath *uint16
	PCwszMemberTag       *uint16
	PCwszMemberFilePath  *uint16
	HMemberFile          syscall.Handle
	PbCalculatedFileHash *byte
	CbCalculatedFileHash uint32
	PCatalogContext      uintptr
	HCatAdmin            uintptr
}

type wintrustData struct {
	CbStruct            uint32
	PPolicyCallbackData uintptr
	PSIPClientData      uintptr
	DwUIChoice          uint32
	FdwRevocationChecks uint32
	DwUnionChoice       uint32
	PUnionData          uintptr // *wintrustFileInfo OR *wintrustCatalogInfo
	DwStateAction       uint32
	HWVTStateData       syscall.Handle
	PwszURLReference    uintptr
	DwProvFlags         uint32
	DwUIContext         uint32
	PSignatureSettings  uintptr
}

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

// verifyEmbedded checks an embedded Authenticode signature.
func verifyEmbedded(path string, hFile syscall.Handle) bool {
	var fi wintrustFileInfo
	fi.CbStruct = uint32(unsafe.Sizeof(fi))
	fi.PCwszFilePath = utf16Ptr(path)
	fi.HFile = hFile

	var wd wintrustData
	wd.CbStruct = uint32(unsafe.Sizeof(wd))
	wd.DwUIChoice = wtdUINone
	wd.FdwRevocationChecks = wtdRevokeNone
	wd.DwUnionChoice = wtdChoiceFile
	wd.PUnionData = uintptr(unsafe.Pointer(&fi))
	wd.DwStateAction = 0 // one-shot verdict; no state data needed
	wd.DwProvFlags = wtdCacheOnlyURLRetrieval

	hr, _, _ := procWinVerifyTrust.Call(
		uintptr(syscall.InvalidHandle),
		uintptr(unsafe.Pointer(&actionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&wd)),
	)
	// PUnionData is a uintptr, so the GC cannot follow it back to fi.
	runtime.KeepAlive(fi)
	runtime.KeepAlive(wd)
	return hr == 0
}

// verifyCatalog resolves the file's security-catalog membership and
// verifies through it (how most Windows built-ins are signed).
func verifyCatalog(path string, hFile syscall.Handle) bool {
	// Windows catalogs can index a member under SHA-256 or the platform
	// default hash algorithm. Trust is still decided by WinVerifyTrust.
	return verifyCatalogWithAlgorithm(path, hFile, "SHA256") ||
		verifyCatalogWithAlgorithm(path, hFile, "")
}

func verifyCatalogWithAlgorithm(path string, hFile syscall.Handle, hashAlgorithm string) bool {
	var hCatAdmin uintptr
	var algorithm *uint16
	if hashAlgorithm != "" {
		algorithm = utf16Ptr(hashAlgorithm)
	}
	if r, _, _ := procAcquireContext2.Call(
		uintptr(unsafe.Pointer(&hCatAdmin)),
		uintptr(unsafe.Pointer(&driverActionVerify)), uintptr(unsafe.Pointer(algorithm)), 0, 0,
	); r == 0 {
		return false
	}
	runtime.KeepAlive(algorithm)
	defer procReleaseContext.Call(hCatAdmin, 0)

	var cbHash uint32
	if r, _, _ := procCalcHashFromFileHnd2.Call(
		hCatAdmin, uintptr(hFile), uintptr(unsafe.Pointer(&cbHash)), 0, 0,
	); r == 0 || cbHash == 0 || cbHash > 64 {
		return false
	}
	hash := make([]byte, cbHash)
	r2, _, _ := procCalcHashFromFileHnd2.Call(
		hCatAdmin,
		uintptr(hFile),
		uintptr(unsafe.Pointer(&cbHash)),
		uintptr(unsafe.Pointer(&hash[0])),
		0,
	)
	if r2 == 0 || cbHash == 0 || int(cbHash) > len(hash) {
		return false
	}
	hash = hash[:cbHash]
	memberTag := utf16Ptr(strings.ToUpper(hex.EncodeToString(hash)))
	var hCatInfo uintptr
	defer func() {
		if hCatInfo != 0 {
			procReleaseCatalogContext.Call(hCatAdmin, hCatInfo, 0)
		}
	}()
	for {
		hr, _, _ := procEnumCatalogFromHash.Call(
			hCatAdmin,
			uintptr(unsafe.Pointer(&hash[0])),
			uintptr(cbHash),
			0,
			uintptr(unsafe.Pointer(&hCatInfo)),
		)
		if hr == 0 {
			// Enumeration releases the previous context on its final call.
			hCatInfo = 0
			break
		}
		hCatInfo = hr

		type catalogInfo struct {
			CbStruct       uint32
			WszCatalogFile [260]uint16
		}
		var ci catalogInfo
		ci.CbStruct = uint32(unsafe.Sizeof(ci))
		if r, _, _ := procCatalogInfoFromCtx.Call(hCatInfo, uintptr(unsafe.Pointer(&ci))); r == 0 {
			continue
		}

		memberPath := utf16Ptr(path)
		var ci2 wintrustCatalogInfo
		ci2.CbStruct = uint32(unsafe.Sizeof(ci2))
		ci2.DwCatalogVersion = 0
		ci2.PCwszCatalogFilePath = &ci.WszCatalogFile[0]
		ci2.PCwszMemberTag = memberTag
		ci2.PCwszMemberFilePath = memberPath
		ci2.HMemberFile = hFile
		ci2.PbCalculatedFileHash = &hash[0]
		ci2.CbCalculatedFileHash = cbHash
		// pcCatalogContext is a PCCTL_CONTEXT, not the HCATINFO handle.
		// The catalog file path supplies the catalog to WinVerifyTrust.
		ci2.HCatAdmin = hCatAdmin

		var wd wintrustData
		wd.CbStruct = uint32(unsafe.Sizeof(wd))
		wd.DwUIChoice = wtdUINone
		wd.FdwRevocationChecks = wtdRevokeNone
		wd.DwUnionChoice = wtdChoiceCatalog
		wd.PUnionData = uintptr(unsafe.Pointer(&ci2))
		wd.DwProvFlags = wtdCacheOnlyURLRetrieval | wtdSaferFlag

		hr2, _, _ := procWinVerifyTrust.Call(
			uintptr(syscall.InvalidHandle),
			uintptr(unsafe.Pointer(&actionGenericVerifyV2)),
			uintptr(unsafe.Pointer(&wd)),
		)
		runtime.KeepAlive(ci2)
		runtime.KeepAlive(wd)
		runtime.KeepAlive(hash)
		runtime.KeepAlive(memberTag)
		runtime.KeepAlive(memberPath)
		if hr2 == 0 {
			return true
		}
	}
	return false
}

// Result summarises a signature verdict.
type Result struct {
	Signed  bool
	Trusted bool // verified against a machine-trusted root (embedded or catalog)
	Revoked bool // signer thumbprint found in the local revoked-cert list
	// NotAccessed is set when the path guard refused to open the file, for
	// example a UNC path. Signed and Trusted are then unknown, not false.
	NotAccessed string
}

var (
	cacheMu sync.RWMutex
	cache   = make(map[string]Result)
)

// CheckFileSignature verifies a file's digital signature (embedded first,
// catalog fallback) with an in-process cache keyed by absolute path. Paths
// rejected by the path guard are never opened; their result carries
// NotAccessed instead of a signature verdict.
func CheckFileSignature(path string) Result {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	cacheMu.RLock()
	if r, ok := cache[abs]; ok {
		cacheMu.RUnlock()
		return r
	}
	cacheMu.RUnlock()

	var res Result
	if err := pathguard.Check(abs); err != nil {
		res = Result{NotAccessed: pathguard.Reason(err)}
	} else {
		res = checkUncached(abs)
	}

	cacheMu.Lock()
	if len(cache) < 8192 { // simple bound; scans rarely exceed this
		cache[abs] = res
	}
	cacheMu.Unlock()
	return res
}

func checkUncached(path string) Result {
	h, err := syscall.CreateFile(
		syscall.StringToUTF16Ptr(path),
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0,
	)
	if err != nil {
		return Result{}
	}
	defer syscall.CloseHandle(h)

	if verifyEmbedded(path, h) || verifyCatalog(path, h) {
		res := Result{Signed: true, Trusted: true}
		// Local revocation check — offline-first, curated list only
		// (no CRL/OCSP). Catalog-only files yield "" from
		// SignerThumbprint and are out of scope v1.
		if tp := SignerThumbprint(path); tp != "" && isRevokedThumbprint(tp) {
			res.Revoked = true
		}
		return res
	}
	return Result{Signed: false, Trusted: false}
}

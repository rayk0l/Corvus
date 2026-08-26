package iocupdate

// Zip decompression caps (review hardening).
//
// Feed archives are third-party controlled; a crafted or corrupted
// archive could declare (or actually decompress to) gigabytes and OOM
// a field endpoint. Every zip entry read goes through safeReadZipEntry,
// which enforces a per-entry cap BEFORE decompressing (cheap central-
// directory check) and a running per-archive total while reading.

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
)

const (
	maxZipEntryBytes = 512 << 20 // 512 MB per zip entry
	maxZipTotalBytes = 768 << 20 // 768 MB decompressed total per archive
)

// errZipTotalCap signals the per-archive running total was exceeded;
// callers use it to stop scanning further entries instead of logging
// one rejection per remaining file.
var errZipTotalCap = errors.New("zip decompressed total exceeds archive cap")

// safeReadZipEntry decompresses one entry under the default caps,
// advancing *seen (running decompressed bytes for the archive).
func safeReadZipEntry(f *zip.File, seen *int64) ([]byte, error) {
	return readZipEntryCapped(f, seen, maxZipEntryBytes, maxZipTotalBytes)
}

// readZipEntryCapped is safeReadZipEntry with explicit limits so tests
// can exercise the caps without multi-GB payloads.
func readZipEntryCapped(f *zip.File, seen *int64, entryCap, totalCap int64) ([]byte, error) {
	if f.UncompressedSize64 > uint64(entryCap) {
		return nil, fmt.Errorf("zip entry %q exceeds %d MB cap", f.Name, entryCap>>20)
	}
	if *seen+int64(f.UncompressedSize64) > totalCap {
		return nil, fmt.Errorf("%w (%d MB): %q", errZipTotalCap, totalCap>>20, f.Name)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	// The header can lie — enforce the entry cap on actual output too.
	data, err := io.ReadAll(io.LimitReader(rc, entryCap+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > entryCap {
		return nil, fmt.Errorf("zip entry %q exceeds %d MB cap", f.Name, entryCap>>20)
	}
	*seen += int64(len(data))
	return data, nil
}

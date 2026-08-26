//go:build windows

package memscan

import (
	"syscall"
	"unsafe"
)

const (
	th32csSnapProcess = 0x2
	maxPath           = 260
)

type processEntry32 struct {
	Size              uint32
	Usage             uint32
	ProcessID         uint32
	DefaultHeapID     uintptr
	ModuleID          uint32
	Threads           uint32
	ParentProcessID   uint32
	PriClassBase      int32
	Flags             uint32
	ExeFile           [maxPath]uint16
}

var (
	procCreateSnap = kernel32.NewProc("CreateToolhelp32Snapshot")
	procNext       = kernel32.NewProc("Process32NextW")
)

func createSnapshot() (syscall.Handle, error) {
	h, _, err := procCreateSnap.Call(uintptr(th32csSnapProcess), 0)
	if h == 0 {
		return 0, err
	}
	var entry processEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	r, _, _ := procNext.Call(h, uintptr(unsafe.Pointer(&entry)))
	if r == 0 {
		return 0, syscall.EINVAL
	}
	return syscall.Handle(h), nil // positioned at first entry
}
